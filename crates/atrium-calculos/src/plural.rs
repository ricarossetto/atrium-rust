//! Concordância de número para textos exibidos ao usuário.

/// Verdadeiro apenas para 1 (ou -1).
pub fn is_singular(count: i64) -> bool {
    count.abs() == 1
}

/// Singular para 1 (ou -1), plural nos demais casos.
pub fn plural<'a>(count: i64, singular: &'a str, plural_form: &'a str) -> &'a str {
    if is_singular(count) {
        singular
    } else {
        plural_form
    }
}
