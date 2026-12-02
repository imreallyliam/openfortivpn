// SPDX-License-Identifier: GPL-3.0-or-later
use std::{collections::HashMap, time::Duration};

use anyhow::{Context, Result, bail, ensure};
use form_urlencoded::Serializer;
use scraper::{Html, Selector};

use super::http::{Http, local_path};
use crate::cli::Config;

fn encoded(pairs: &[(&str, &str)]) -> String {
    Serializer::new(String::new())
        .extend_pairs(pairs.iter().copied())
        .finish()
}

async fn token_form(body: &[u8], cfg: &Config) -> Result<String> {
    let body = std::str::from_utf8(body).context("invalid login response")?;
    let fields: HashMap<_, _> = body
        .trim()
        .split(['&', ',', '\r', '\n'])
        .filter_map(|f| f.trim().split_once('='))
        .collect();
    match fields.get("ret") {
        Some(&"0") => bail!("gateway rejected VPN credentials"),
        Some(&"6") => bail!("gateway requires an unsupported authentication challenge"),
        _ => {}
    }
    let token = fields
        .get("tokeninfo")
        .context("gateway did not issue a session cookie or a token challenge")?;
    let otp = if token.starts_with("ftm_push") && cfg.otp.is_none() && !cfg.no_ftm_push {
        eprintln!("Approve the FortiToken push request.");
        None
    } else {
        Some(cfg.prompt_otp("2fa").await?)
    };
    let mut form = Serializer::new(String::new());
    form.append_pair("username", &cfg.username)
        .append_pair("realm", &cfg.realm);
    // Challenge fields are already form-encoded by FortiOS. Decode once before
    // encoding them with the user's response, preserving literal delimiters.
    for name in ["reqid", "polid", "grp", "portal", "peer"] {
        form.append_pair(name, &decoded(fields.get(name).copied().unwrap_or(""))?);
    }
    if let Some(otp) = otp {
        form.append_pair("code", &otp)
            .append_pair("code2", "")
            .append_pair(
                "magic",
                &decoded(fields.get("magic").copied().unwrap_or(""))?,
            );
    } else {
        form.append_pair("ftmpush", "1");
    }
    Ok(form.finish())
}

fn decoded(value: &str) -> Result<String> {
    // parse() returns key/value pairs and accepts percent escapes plus spaces.
    let pair = format!("v={value}");
    Ok(form_urlencoded::parse(pair.as_bytes())
        .next()
        .context("malformed token challenge")?
        .1
        .into_owned())
}

struct Challenge {
    path: String,
    fields: Vec<(String, String)>,
    otp_field: String,
}

fn html_challenge(body: &[u8], realm: &str) -> Result<Challenge> {
    let html = Html::parse_document(std::str::from_utf8(body).context("invalid OTP page")?);
    let forms = Selector::parse("form[action]").expect("static selector");
    let inputs = Selector::parse("input[name]").expect("static selector");
    for form in html.select(&forms) {
        let path = form.value().attr("action").unwrap_or_default();
        let mut fields = Vec::new();
        let mut secret = None;
        for input in form.select(&inputs) {
            let attrs = input.value();
            let name = attrs.attr("name").unwrap_or_default();
            let ty = attrs.attr("type").unwrap_or_default();
            if ty.eq_ignore_ascii_case("hidden") {
                fields.push((
                    name.to_owned(),
                    attrs.attr("value").unwrap_or_default().to_owned(),
                ));
            } else if ty.eq_ignore_ascii_case("password") {
                ensure!(secret.is_none(), "ambiguous OTP form");
                secret = Some(name.to_owned());
            }
        }
        if let Some(name) = secret {
            local_path(path)?;
            if !realm.is_empty() && !fields.iter().any(|(name, _)| name == "realm") {
                fields.push(("realm".to_string(), realm.to_owned()));
            }
            return Ok(Challenge {
                path: path.to_owned(),
                fields,
                otp_field: name,
            });
        }
    }
    bail!("gateway rejected VPN credentials or returned an unsupported OTP form")
}

pub(super) async fn login(http: &mut Http<'_>, cfg: &Config) -> Result<String> {
    if let Some(cookie) = &cfg.cookie {
        return Ok(cookie.clone());
    }
    let mut res = if let Some(id) = &cfg.saml_session_id {
        let query = encoded(&[("id", id)]);
        http.request("GET", &format!("/remote/saml/auth_id?{query}"), None, "")
            .await?
    } else if cfg.username.is_empty() && cfg.password.is_empty() {
        http.request("GET", "/remote/login", None, "").await?
    } else {
        let mut fields = vec![
            ("username", cfg.username.as_str()),
            ("realm", &cfg.realm),
            ("ajax", "1"),
        ];
        if cfg.password.is_empty() {
            fields.extend([("redir", "/remote/index"), ("just_logged_in", "1")]);
        } else {
            fields.push(("credential", &cfg.password));
        }
        http.request("POST", "/remote/logincheck", None, &encoded(&fields))
            .await?
    };
    if res.status == 401 {
        let mut challenge = html_challenge(&res.body, &cfg.realm)?;
        let otp = cfg.prompt_otp("otp").await?;
        challenge.fields.push((challenge.otp_field, otp));
        let data = Serializer::new(String::new())
            .extend_pairs(challenge.fields)
            .finish();
        tokio::time::sleep(Duration::from_secs(cfg.otp_delay)).await;
        res = http.request("POST", &challenge.path, None, &data).await?;
    }
    res.success()?;
    if let Some(cookie) = res.cookies.pop() {
        return Ok(cookie);
    }

    let data = token_form(&res.body, cfg).await?;
    tokio::time::sleep(Duration::from_secs(cfg.otp_delay)).await;
    let mut result = http
        .request("POST", "/remote/logincheck", None, &data)
        .await?;
    result.success()?;
    result
        .cookies
        .pop()
        .context("gateway rejected the second authentication factor")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn html_otp_form_keeps_hidden_fields_and_uses_only_local_actions() {
        let html =
            br#"<FORM ACTION="/remote/logincheck"><input type=hidden name=magic value="a&amp;b">
        <INPUT TYPE=password NAME=credential></FORM>"#;
        let challenge = html_challenge(html, "engineering").unwrap();
        assert_eq!(challenge.path, "/remote/logincheck");
        assert_eq!(challenge.otp_field, "credential");
        assert_eq!(
            challenge.fields,
            [
                ("magic".to_owned(), "a&b".to_owned()),
                ("realm".to_owned(), "engineering".to_owned())
            ]
        );
        assert!(
            html_challenge(
                br#"<form action="//other.example"><input type=password name=x></form>"#,
                ""
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn token_form_preserves_challenge_values_and_encodes_the_code() {
        let cfg = Config::from_args(&[
            "vpn",
            "localhost",
            "-u",
            "test",
            "-p",
            "password",
            "--otp",
            "a&b",
        ])
        .unwrap();
        let form = token_form(
            b"ret=2,tokeninfo=ftm_push,reqid=123,grp=Dev%26Ops,magic=abc%2Bdef",
            &cfg,
        )
        .await
        .unwrap();
        let fields: HashMap<_, _> = form_urlencoded::parse(form.as_bytes()).collect();
        assert_eq!(fields["code"], "a&b");
        assert_eq!(fields["grp"], "Dev&Ops");
        assert_eq!(fields["magic"], "abc+def");
        assert!(!fields.contains_key("ftmpush"));
    }
}
