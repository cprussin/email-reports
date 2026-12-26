//! The login page.

use maud::{Html, html};

use crate::shell::document;

/// Why someone was not let in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// Logging in did not finish.
    Failed,
    /// This address is not listed.
    NotAllowed(String),
}

/// Renders the login page, saying why the last try was refused.
#[must_use]
pub fn render(refusal: Option<&Refusal>) -> String {
    document(
        "Sign in",
        &html! {
            body.login {
                main {
                    img.logo src="/icon.svg" alt="" width="56" height="56";
                    h1 { "Email reports" }
                    @if let Some(refusal) = refusal {
                        p.refusal role="alert" {
                            @match refusal {
                                Refusal::Failed => "Signing in did not work. Try again.",
                                Refusal::NotAllowed(email) => { strong { (email) } " does not have access." }
                            }
                        }
                    }
                    a.google href="/login" { (google()) "Sign in with Google" }
                }
            }
        },
    )
}

/// Google's logo, in the colors it requires.
const fn google() -> Html {
    html! {
        svg viewBox="0 0 48 48" aria-hidden="true" {
            path fill="#EA4335" d="M24 9.5c3.54 0 6.71 1.22 9.21 3.6l6.85-6.85C35.9 2.38 30.47 0 24 0 14.62 0 6.51 5.38 2.56 13.22l7.98 6.19C12.43 13.72 17.74 9.5 24 9.5z" {}
            path fill="#4285F4" d="M46.98 24.55c0-1.57-.15-3.09-.38-4.55H24v9.02h12.94c-.58 2.96-2.26 5.48-4.78 7.18l7.73 6c4.51-4.18 7.09-10.36 7.09-17.65z" {}
            path fill="#FBBC05" d="M10.53 28.59c-.48-1.45-.76-2.99-.76-4.59s.27-3.14.76-4.59l-7.98-6.19C.92 16.46 0 20.12 0 24c0 3.88.92 7.54 2.56 10.78l7.97-6.19z" {}
            path fill="#34A853" d="M24 48c6.48 0 11.93-2.13 15.89-5.81l-7.73-6c-2.15 1.45-4.92 2.3-8.16 2.3-6.26 0-11.57-4.22-13.47-9.91l-7.98 6.19C6.51 42.62 14.62 48 24 48z" {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Refusal, render};

    #[test]
    fn says_who_was_refused() {
        assert!(!render(None).contains("role=\"alert\""));
        let page = render(Some(&Refusal::NotAllowed("<b>@example.com".to_owned())));
        assert!(page.contains("&lt;b&gt;@example.com"));
    }
}
