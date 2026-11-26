use axum::http::request::Parts;
use litellm_config::GeneralSettings;
use litellm_gateway_auth_core::{Credential, Via};

use super::{Admit, Authentication, Reason, Refused, head::TEAM_HEADER};

/// Each caller the core hands back is matched by name, with no catch-all, so a caller the native
/// host learns to serve does not compile here until it is named native or not. A credential the
/// core did not authenticate is over the error's name, which for a JWT includes every decision
/// that reads the model, since the core is not handed one before the body is read. A key a JWT
/// maps to takes the key path, so its scope mappings are refused here.
/// With a customer claim mapped, Python resolves the customer a verified JWT names after auth, and
/// applies that customer's budgets and models, which the native app does not.
/// Only the JWT path reads the team header, and Python code after auth reads it beside a key, so a
/// key that sends one stays with Python, a key a JWT maps to included. A JWT whose caller belongs
/// to a team or names a user stays with Python too, since the native spend log charges neither yet.
pub(super) fn caller(
    admit: &Admit,
    request: &Parts,
    authentication: &Authentication,
) -> Option<Reason> {
    let team_header = || {
        request
            .headers
            .contains_key(TEAM_HEADER)
            .then(|| Reason::new(Refused::Headers, TEAM_HEADER))
    };
    let scope_mappings = || {
        scope_mappings_enforced(&admit.config.general_settings)
            .then(|| Reason::new(Refused::Settings, "enforce_scope_based_access"))
    };
    match authentication {
        Ok(caller) => match &caller.credential {
            Credential::MasterKey
            | Credential::Key {
                via: Via::OwnToken, ..
            } => team_header(),
            Credential::Key {
                via: Via::MappedJwt(_),
                ..
            } => team_header()
                .or_else(scope_mappings)
                .or_else(|| customer_claims(admit)),
            Credential::Jwt { .. } => customer_claims(admit).or_else(|| {
                let holder = &caller.affiliation.holder;
                let charged = holder
                    .team()
                    .map(|_| "team")
                    .or_else(|| holder.user().map(|_| "user"))?;
                Some(Reason::new(Refused::Credential, charged))
            }),
        },
        Err(error) => Some(Reason::new(
            Refused::Credential,
            <&'static str>::from(error),
        )),
    }
}

fn scope_mappings_enforced(general: &GeneralSettings) -> bool {
    general.litellm_jwtauth.as_ref().is_some_and(|jwt| {
        jwt.enforce_scope_based_access
            && jwt
                .scope_mappings
                .as_deref()
                .is_some_and(|mappings| !mappings.is_empty())
    })
}

fn customer_claims(admit: &Admit) -> Option<Reason> {
    maps_customer_claims(&admit.config.general_settings)
        .then(|| Reason::new(Refused::Settings, "customer_jwt_fields"))
}

/// `_maps_customer_claims`, over the settings and every issuer.
fn maps_customer_claims(general: &GeneralSettings) -> bool {
    general.litellm_jwtauth.as_ref().is_some_and(|jwt| {
        let by_issuer = jwt
            .issuers
            .as_deref()
            .unwrap_or_default()
            .iter()
            .flat_map(|issuer| {
                [
                    &issuer.customer_org_alias_jwt_field,
                    &issuer.customer_member_id_jwt_field,
                    &issuer.customer_team_id_jwt_field,
                ]
            });
        [
            &jwt.customer_org_alias_jwt_field,
            &jwt.customer_member_id_jwt_field,
            &jwt.customer_team_id_jwt_field,
        ]
        .into_iter()
        .chain(by_issuer)
        .any(Option::is_some)
    })
}

#[cfg(test)]
mod tests {
    use axum::http::Request;
    use litellm_config::{Config, LitellmRole};
    use litellm_gateway_auth::Authenticated;
    use litellm_gateway_auth_core::{Affiliation, Caller, Holder, JwtActor, JwtStamp, Named, Team};
    use rstest::rstest;

    use super::*;
    use crate::host::NativeRows;

    #[rstest]
    #[case::no_customer_claim("    team_id_jwt_field: team\n", false)]
    #[case::in_the_settings("    customer_member_id_jwt_field: customer.member\n", true)]
    #[case::in_an_issuer(
        "    issuers:\n      - issuer: https://idp.example\n        customer_org_alias_jwt_field: customer.org\n",
        true
    )]
    fn a_config_that_maps_a_customer_claim_is_one_python_resolves(
        #[case] jwtauth: &str,
        #[case] maps: bool,
    ) {
        let yaml = format!("general_settings:\n  litellm_jwtauth:\n{jwtauth}");
        let config = Config::from_yaml(&yaml).unwrap();

        assert_eq!(maps_customer_claims(&config.general_settings), maps);
    }

    fn user() -> Named<litellm_gateway_auth_core::record::UserRecord> {
        Named::Unstored("user-1".to_owned())
    }

    fn team() -> Team<NativeRows> {
        Team::Unstored("team-1".to_owned())
    }

    #[rstest]
    #[case::nobody(Holder::Nobody, None)]
    #[case::a_user(Holder::User(user()), Some("user"))]
    #[case::a_team(Holder::Team(team()), Some("team"))]
    #[case::a_member(Holder::Member { user: user(), team: team(), membership: None }, Some("team"))]
    fn a_jwt_stays_with_python_while_what_it_is_charged_to_is_not_charged_natively(
        #[case] holder: Holder<NativeRows>,
        #[case] over: Option<&str>,
    ) {
        let config = Config::from_yaml("general_settings:\n  master_key: gateway-key\n").unwrap();
        let request = Request::builder().body(()).unwrap().into_parts().0;
        let authentication: Authentication = Ok(Authenticated::from(Caller {
            credential: Credential::Jwt {
                jwt: JwtStamp {
                    claims: serde_json::Map::new(),
                    user_email: None,
                },
                actor: JwtActor::User {
                    role: LitellmRole::InternalUser,
                },
            },
            affiliation: Affiliation {
                holder,
                org: None,
                project: None,
            },
            end_user: None,
        }));

        let reason = caller(&Admit::over(&config, vec![]), &request, &authentication);

        assert_eq!(
            reason.map(|reason| reason.over.to_string()).as_deref(),
            over
        );
    }
}
