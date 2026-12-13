//! # Login
//!
//! Login related requests

use std::time::{SystemTime, UNIX_EPOCH};

/// Request body for username password login
#[derive(Debug)]
pub struct UsernamePasswordLoginRequest {
    username: String,
    enc_password: String,
    query_params: String,
    opt_into_one_tap: String,
}

impl UsernamePasswordLoginRequest {
    pub fn new(username: String, password: String) -> Self {
        let now = SystemTime::now();
        let timestamp = now
            .duration_since(UNIX_EPOCH)
            .expect("Time went backwards")
            .as_secs();
        let enc_password = format!("#PWD_INSTAGRAM_BROWSER:0:{}:{}", timestamp, password);
        Self {
            username,
            enc_password,
            query_params: "{}".to_string(),
            opt_into_one_tap: "false".to_string(),
        }
    }

    pub fn form(self) -> Vec<(String, String)> {
        vec![
            ("username".to_string(), self.username),
            ("enc_password".to_string(), self.enc_password),
            ("queryParams".to_string(), self.query_params),
            ("optIntoOneTap".to_string(), self.opt_into_one_tap),
        ]
    }
}

/// Response for username password login
#[derive(Deserialize, Debug)]
pub struct UsernamePasswordLoginResponse {
    #[serde(default)]
    pub authenticated: bool,
    pub status: Option<String>,
    pub message: Option<String>,
    #[serde(default)]
    two_factor_required: bool,
    checkpoint_url: Option<String>,
    error_type: Option<String>,
    user: Option<bool>,
}

impl UsernamePasswordLoginResponse {
    pub fn rejection_reason(&self) -> &'static str {
        if self.two_factor_required {
            return "two-factor authentication required";
        }
        if self.checkpoint_url.is_some() {
            return "account verification required";
        }
        for code in [self.error_type.as_deref(), self.message.as_deref()]
            .into_iter()
            .flatten()
        {
            match code {
                "challenge_required" | "checkpoint_required" => {
                    return "account verification required";
                }
                "bad_password" | "invalid_credentials" => return "credentials rejected",
                "invalid_user" | "invalid_username" => return "username rejected",
                "feedback_required" | "sentry_block" => return "login restricted by Instagram",
                "rate_limit_error" | "Please wait a few minutes before you try again." => {
                    return "login temporarily rate limited";
                }
                _ => {}
            }
        }
        if self.user == Some(false) {
            return "username rejected";
        }
        "login rejected"
    }
}

/// Request to logout
#[derive(Serialize, Debug)]
pub struct LogoutRequest {
    csrfmiddlewaretoken: String,
}

impl LogoutRequest {
    pub fn new(csrfmiddlewaretoken: String) -> Self {
        Self {
            csrfmiddlewaretoken,
        }
    }

    pub fn form(self) -> Vec<(String, String)> {
        vec![("csrfmiddlewaretoken".to_string(), self.csrfmiddlewaretoken)]
    }
}

#[cfg(test)]
mod test {

    use super::*;

    use pretty_assertions::assert_eq;

    #[test]
    fn should_build_username_password_login_request() {
        let req = UsernamePasswordLoginRequest::new("pippo".to_string(), "secret".to_string());
        assert_eq!(&req.username, "pippo");
        let enc_password = req.enc_password.clone();
        assert_eq!(
            req.form(),
            vec![
                ("username".to_string(), "pippo".to_string()),
                ("enc_password".to_string(), enc_password),
                ("queryParams".to_string(), "{}".to_string()),
                ("optIntoOneTap".to_string(), "false".to_string()),
            ]
        );
    }

    #[test]
    fn should_classify_login_rejections_without_exposing_response_data() {
        for (body, expected) in [
            (
                r#"{"status":"fail","two_factor_required":true}"#,
                "two-factor authentication required",
            ),
            (
                r#"{"message":"challenge_required"}"#,
                "account verification required",
            ),
            (r#"{"error_type":"bad_password"}"#, "credentials rejected"),
            (
                r#"{"status":"fail","message":"unrecognized private value"}"#,
                "login rejected",
            ),
        ] {
            let response: UsernamePasswordLoginResponse = serde_json::from_str(body).unwrap();
            assert!(!response.authenticated);
            assert_eq!(response.rejection_reason(), expected);
        }
    }

    #[test]
    fn should_build_logout_request() {
        let req = LogoutRequest::new("token".to_string());
        assert_eq!(&req.csrfmiddlewaretoken, "token");
        assert_eq!(
            req.form(),
            vec![("csrfmiddlewaretoken".to_string(), "token".to_string()),]
        );
    }
}
