//! Normalização de texto determinística (caixa, acentos e pontuação).
//!
//! Espelha `normalizeSearchText` de `lib/search-index.mjs` e
//! `normalizeIdentityText` de `lib/publications/intimation-identity.mjs`:
//! remove acentos do português brasileiro, baixa a caixa e colapsa espaços.
//! A remoção de acentos usa uma tabela explícita para os caracteres latinos
//! do português (incluindo formas decompostas U+0300–U+036F), sem depender
//! de tabelas Unicode externas.

/// Remove acentos latinos comuns do português e converte para minúsculas.
pub fn strip_accents_lowercase(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        // Marcas combinantes de diacríticos (forma decomposta NFD).
        if ('\u{0300}'..='\u{036f}').contains(&ch) {
            continue;
        }
        let mapped = match ch {
            'À' | 'Á' | 'Â' | 'Ã' | 'Ä' | 'Å' | 'Ā' | 'Ă' | 'Ą' => 'a',
            'à' | 'á' | 'â' | 'ã' | 'ä' | 'å' | 'ā' | 'ă' | 'ą' => 'a',
            'È' | 'É' | 'Ê' | 'Ë' | 'Ē' | 'Ĕ' | 'Ė' | 'Ę' | 'Ě' => 'e',
            'è' | 'é' | 'ê' | 'ë' | 'ē' | 'ĕ' | 'ė' | 'ę' | 'ě' => 'e',
            'Ì' | 'Í' | 'Î' | 'Ï' | 'Ĩ' | 'Ī' | 'Ĭ' | 'Į' | 'İ' => 'i',
            'ì' | 'í' | 'î' | 'ï' | 'ĩ' | 'ī' | 'ĭ' | 'į' | 'ı' => 'i',
            'Ò' | 'Ó' | 'Ô' | 'Õ' | 'Ö' | 'Ø' | 'Ō' | 'Ŏ' | 'Ő' => 'o',
            'ò' | 'ó' | 'ô' | 'õ' | 'ö' | 'ø' | 'ō' | 'ŏ' | 'ő' => 'o',
            'Ù' | 'Ú' | 'Û' | 'Ü' | 'Ũ' | 'Ū' | 'Ŭ' | 'Ů' | 'Ű' | 'Ų' => 'u',
            'ù' | 'ú' | 'û' | 'ü' | 'ũ' | 'ū' | 'ŭ' | 'ů' | 'ű' | 'ų' => 'u',
            'Ý' | 'Þ' => 'y',
            'ý' | 'ÿ' => 'y',
            'Ç' | 'Ć' | 'Ĉ' | 'Ċ' | 'Č' => 'c',
            'ç' | 'ć' | 'ĉ' | 'ċ' | 'č' => 'c',
            'Ñ' | 'Ń' | 'Ņ' | 'Ň' => 'n',
            'ñ' | 'ń' | 'ņ' | 'ň' => 'n',
            'Š' => 's',
            'š' | 'ş' => 's',
            'Ž' => 'z',
            'ž' => 'z',
            'Æ' => 'a',
            'æ' => 'a',
            'Œ' => 'o',
            'œ' => 'o',
            'Ð' | 'Đ' => 'd',
            'ð' | 'đ' => 'd',
            'Ł' => 'l',
            'ł' => 'l',
            'Ŕ' | 'Ř' => 'r',
            'ŕ' | 'ř' => 'r',
            'Ś' | 'Ş' | 'Ș' => 's',
            'ś' | 'ș' => 's',
            'Ţ' | 'Ť' | 'Ț' => 't',
            'ţ' | 'ť' | 'ț' => 't',
            'Ÿ' => 'y',
            _ => ch,
        };
        for lower in mapped.to_lowercase() {
            out.push(lower);
        }
    }
    out
}

/// Normalização de busca: sem acentos, minúsculas, espaços colapsados.
/// Mantém a pontuação (como no Senda), apenas colapsa sequências de espaço.
pub fn normalize_search_text(value: &str) -> String {
    let stripped = strip_accents_lowercase(value);
    let mut out = String::with_capacity(stripped.len());
    let mut last_was_space = true; // ignora espaço inicial
    for ch in stripped.chars() {
        if ch.is_whitespace() {
            if !last_was_space {
                out.push(' ');
                last_was_space = true;
            }
        } else {
            out.push(ch);
            last_was_space = false;
        }
    }
    while out.ends_with(' ') {
        out.pop();
    }
    out
}

/// Normalização de identidade de publicações: sem acentos, minúsculas,
/// `ºª°` viram espaço e qualquer caractere não alfanumérico vira espaço.
pub fn normalize_identity_text(value: &str) -> String {
    let stripped = strip_accents_lowercase(value);
    let mut out = String::with_capacity(stripped.len());
    let mut last_was_space = true;
    for ch in stripped.chars() {
        let is_space = ch == 'º' || ch == 'ª' || ch == '°' || !ch.is_alphanumeric();
        if is_space {
            if !last_was_space {
                out.push(' ');
                last_was_space = true;
            }
        } else {
            out.push(ch);
            last_was_space = false;
        }
    }
    while out.ends_with(' ') {
        out.pop();
    }
    out
}

/// Tokens de busca: texto normalizado dividido por espaços, sem vazios.
pub fn tokenize_search(value: &str) -> Vec<String> {
    normalize_search_text(value)
        .split(' ')
        .filter(|t| !t.is_empty())
        .map(str::to_string)
        .collect()
}

/// Apenas dígitos da entrada (como `cleanCnj`/`normalizeCnjDigits` do Senda).
pub fn digits_only(value: &str) -> String {
    value.chars().filter(|c| c.is_ascii_digit()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remove_acentos_e_caixa() {
        assert_eq!(normalize_search_text("  AçÚCAR  É Pão "), "acucar e pao");
        assert_eq!(
            normalize_identity_text("Intimação Nº 1.234 — Prazo!"),
            "intimacao n 1 234 prazo"
        );
    }

    #[test]
    fn tokens() {
        assert_eq!(tokenize_search("OAB/RS 000000"), vec!["oab/rs", "000000"]);
        assert!(tokenize_search("   ").is_empty());
    }
}
