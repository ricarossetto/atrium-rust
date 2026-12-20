//! Normalização de texto, entidades HTML e conversão HTML→texto.
//!
//! Espelha os helpers puros do Senda (`normalizeText`, `decodeHtmlEntities`,
//! `htmlToText` em `collector/adapters/djen.mjs` e `normalizeIdentityText`
//! em `lib/publications/intimation-identity.mjs`), sem dependência de DOM:
//! a remoção de marcações segue a mesma estratégia de retirar
//! `script`/`style`/`head` e substituir as demais etiquetas por espaço.

/// Mantém apenas os dígitos ASCII de `valor`.
pub fn digits_only(valor: &str) -> String {
    valor.chars().filter(|c| c.is_ascii_digit()).collect()
}

/// Colapsa qualquer sequência de espaços em um único espaço, apara as
/// pontas e limita a `max` caracteres (contados por caractere, não byte).
pub fn collapse_whitespace(valor: &str, max: usize) -> String {
    let mut resultado = String::new();
    let mut ultimo_espaco = true; // suprime espaço inicial
    for caractere in valor.chars() {
        if caractere.is_whitespace() {
            if !ultimo_espaco {
                resultado.push(' ');
                ultimo_espaco = true;
            }
        } else {
            resultado.push(caractere);
            ultimo_espaco = false;
        }
    }
    let aparado = resultado.trim_end().to_string();
    aparado.chars().take(max).collect()
}

/// Limita `valor` a `max` caracteres.
pub fn truncate_chars(valor: &str, max: usize) -> String {
    if valor.chars().count() <= max {
        valor.to_string()
    } else {
        valor.chars().take(max).collect()
    }
}

/// Substitui uma letra acentuada pelo seu caractere base (tabela para o
/// alfabeto latino usado no português). Demais caracteres voltam iguais.
pub fn strip_accents_char(c: char) -> char {
    match c {
        'à' | 'á' | 'â' | 'ã' | 'ä' | 'À' | 'Á' | 'Â' | 'Ã' | 'Ä' => 'a',
        'è' | 'é' | 'ê' | 'ë' | 'È' | 'É' | 'Ê' | 'Ë' => 'e',
        'ì' | 'í' | 'î' | 'ï' | 'Ì' | 'Í' | 'Î' | 'Ï' => 'i',
        'ò' | 'ó' | 'ô' | 'õ' | 'ö' | 'Ò' | 'Ó' | 'Ô' | 'Õ' | 'Ö' => 'o',
        'ù' | 'ú' | 'û' | 'ü' | 'Ù' | 'Ú' | 'Û' | 'Ü' => 'u',
        'ç' | 'Ç' => 'c',
        'ñ' | 'Ñ' => 'n',
        'ý' | 'ÿ' | 'Ý' | 'Ÿ' => 'y',
        _ => c,
    }
}

/// Texto de identidade: remove acentos e marcas combinantes, baixa a caixa,
/// troca ordinais (`º`, `ª`, `°`) e qualquer sequência não alfanumérica por
/// um único espaço. Espelha `normalizeIdentityText` de
/// `lib/publications/intimation-identity.mjs`.
pub fn normalize_identity_text(valor: &str) -> String {
    let mut resultado = String::new();
    let mut ultimo_espaco = true;
    for bruto in valor.chars() {
        // Marcas combinantes (NFD) não entram no texto de identidade.
        if ('\u{0300}'..='\u{036f}').contains(&bruto) {
            continue;
        }
        if bruto == 'ª' || bruto == 'º' || bruto == '°' {
            if !ultimo_espaco {
                resultado.push(' ');
                ultimo_espaco = true;
            }
            continue;
        }
        let c = strip_accents_char(bruto);
        let minuscula: Vec<char> = c.to_lowercase().collect();
        for m in minuscula {
            let aceito = m.is_alphanumeric() && m != 'ª' && m != 'º' && m != '°';
            if aceito {
                resultado.push(m);
                ultimo_espaco = false;
            } else if !ultimo_espaco {
                resultado.push(' ');
                ultimo_espaco = true;
            }
        }
    }
    resultado.trim().to_string()
}

/// Versão de `valor` em minúsculas Unicode e sem acentos latinos comuns, útil
/// para buscar marcadores em português sem depender de expressões regulares.
/// Note que `char::to_lowercase()` pode expandir determinados caracteres
/// Unicode (ex.: `'İ'` → `'i'` + `'\u{307}'`), portanto o comprimento em
/// `char`s pode diferir do original; não use índices do retorno para fatiar
/// `valor` diretamente.
pub fn folded_chars(valor: &str) -> Vec<char> {
    let mut resultado = Vec::with_capacity(valor.chars().count());
    for c in valor.chars() {
        let base = strip_accents_char(c);
        resultado.extend(base.to_lowercase());
    }
    resultado
}

fn named_entity(nome: &str) -> Option<&'static str> {
    Some(match nome {
        "nbsp" => " ",
        "amp" => "&",
        "lt" => "<",
        "gt" => ">",
        "quot" => "\"",
        "apos" => "'",
        "ccedil" => "ç",
        "aacute" => "á",
        "eacute" => "é",
        "iacute" => "í",
        "oacute" => "ó",
        "uacute" => "ú",
        "agrave" => "à",
        "egrave" => "è",
        "igrave" => "ì",
        "ograve" => "ò",
        "ugrave" => "ù",
        "atilde" => "ã",
        "etilde" => "ẽ",
        "itilde" => "ĩ",
        "otilde" => "õ",
        "utilde" => "ũ",
        "ntilde" => "ñ",
        "acirc" => "â",
        "ecirc" => "ê",
        "icirc" => "î",
        "ocirc" => "ô",
        "ucirc" => "û",
        "auml" => "ä",
        "euml" => "ë",
        "iuml" => "ï",
        "ouml" => "ö",
        "uuml" => "ü",
        "ordf" => "ª",
        "ordm" => "º",
        "deg" => "°",
        "sect" => "§",
        "copy" => "©",
        "reg" => "®",
        "trade" => "™",
        "ndash" => "–",
        "mdash" => "—",
        "lsquo" => "‘",
        "rsquo" => "’",
        "ldquo" => "“",
        "rdquo" => "”",
        "bull" => "•",
        "hellip" => "…",
        _ => return None,
    })
}

/// Decodifica entidades HTML nomeadas (superset do mapa do Senda) e
/// numéricas decimais/hexadecimais. Entidade desconhecida é preservada.
pub fn decode_html_entities(valor: &str) -> String {
    let mut resultado = String::with_capacity(valor.len());
    let caracteres: Vec<char> = valor.chars().collect();
    let mut i = 0;
    while i < caracteres.len() {
        if caracteres[i] == '&' {
            // Procura o ';' em até 12 caracteres.
            let mut j = i + 1;
            let mut entidade = String::new();
            while j < caracteres.len() && j - i <= 12 && caracteres[j] != ';' {
                entidade.push(caracteres[j]);
                j += 1;
            }
            if j < caracteres.len() && caracteres[j] == ';' && !entidade.is_empty() {
                let decodificado = decode_one_entity(&entidade);
                if let Some(texto) = decodificado {
                    resultado.push_str(&texto);
                    i = j + 1;
                    continue;
                }
            }
        }
        resultado.push(caracteres[i]);
        i += 1;
    }
    resultado
}

fn decode_one_entity(entidade: &str) -> Option<String> {
    let minuscula = entidade.to_lowercase();
    if let Some(hex) = minuscula.strip_prefix("#x") {
        let codigo = u32::from_str_radix(hex, 16).ok()?;
        return char::from_u32(codigo).map(|c| c.to_string());
    }
    if let Some(dec) = minuscula.strip_prefix('#') {
        let codigo: u32 = dec.parse().ok()?;
        return char::from_u32(codigo).map(|c| c.to_string());
    }
    named_entity(&minuscula).map(|s| s.to_string())
}

/// Indica se `html` contém marcação (mesma heurística do normalizador do
/// Domicílio no Senda).
pub fn looks_like_html(valor: &str) -> bool {
    let minusculo = valor.to_lowercase();
    [
        "<html", "<head", "<body", "<p", "<div", "<br", "<span", "<table", "<script", "<style",
    ]
    .iter()
    .any(|marca| minusculo.contains(marca))
}

/// Remove blocos `script`/`style`/`head` (com conteúdo), troca as demais
/// etiquetas por espaço e decodifica entidades. Espelha `htmlToText`.
pub fn html_to_text(valor: &str) -> String {
    let sem_blocos = remove_tagged_blocks(valor, &["script", "style", "head"]);
    let mut resultado = String::with_capacity(sem_blocos.len());
    let mut dentro_de_tag = false;
    for c in sem_blocos.chars() {
        match c {
            '<' => {
                dentro_de_tag = true;
                resultado.push(' ');
            }
            '>' => dentro_de_tag = false,
            _ if !dentro_de_tag => resultado.push(c),
            _ => {}
        }
    }
    let decodificado = decode_html_entities(&resultado);
    collapse_whitespace(&decodificado, usize::MAX / 2)
}

/// Remove `<nome ...>...</nome>` (sem aninhamento da mesma etiqueta, como
/// nas implementações por expressão regular do Senda). A comparação de nomes
/// de tags é ASCII case-insensitive (preservando mapeamento 1:1 com caracteres
/// Unicode como `'İ'`) e evita varredura O(N²) quando há tags sem fechamento.
pub fn remove_tagged_blocks(valor: &str, nomes: &[&str]) -> String {
    let original: Vec<char> = valor.chars().collect();
    let ascii_lower: Vec<char> = original.iter().map(|c| c.to_ascii_lowercase()).collect();
    let nomes_lower: Vec<String> = nomes.iter().map(|n| n.to_ascii_lowercase()).collect();
    let mut sem_fechamento = vec![false; nomes_lower.len()];
    let mut manter = vec![true; original.len()];
    let mut i = 0;
    while i < original.len() {
        if original[i] != '<' {
            i += 1;
            continue;
        }
        // Nome da etiqueta de abertura.
        let mut j = i + 1;
        let mut nome = String::new();
        while j < original.len() && original[j].is_ascii_alphanumeric() {
            nome.push(ascii_lower[j]);
            j += 1;
        }
        let Some(nome_idx) = nomes_lower.iter().position(|n| n == &nome) else {
            i += 1;
            continue;
        };
        if sem_fechamento[nome_idx] {
            i += 1;
            continue;
        }
        // Fim da etiqueta de abertura.
        let mut fim_abertura = j;
        while fim_abertura < original.len() && original[fim_abertura] != '>' {
            fim_abertura += 1;
        }
        if fim_abertura >= original.len() {
            break;
        }
        let fechamento: Vec<char> = format!("</{nome}").chars().collect();
        let fechamento_len = fechamento.len();
        let mut k = fim_abertura + 1;
        let mut fim_bloco = None;
        while k + fechamento_len <= original.len() {
            if ascii_lower[k..k + fechamento_len] == fechamento[..] {
                let mut depois = k + fechamento_len;
                while depois < original.len() && original[depois] != '>' {
                    depois += 1;
                }
                fim_bloco = Some((depois + 1).min(original.len()));
                break;
            }
            k += 1;
        }
        // Sem fechamento correspondente, preserva o trecho (o Senda usa
        // expressão regular não gananciosa, que também não remove bloco aberto)
        // e marca que não existe mais `</nome>` até o fim da entrada.
        match fim_bloco {
            Some(fim) => {
                for manter_pos in manter.iter_mut().take(fim.min(original.len())).skip(i) {
                    *manter_pos = false;
                }
                i = fim;
            }
            None => {
                sem_fechamento[nome_idx] = true;
                i += 1;
            }
        }
    }
    original
        .iter()
        .zip(manter.iter())
        .filter(|(_, manter)| **manter)
        .map(|(c, _)| *c)
        .collect()
}

/// Texto limpo de um fragmento HTML de célula/rótulo (como o `cleanText`
/// dos parsers eproc do Senda).
pub fn clean_html_fragment(valor: &str) -> String {
    collapse_whitespace(&html_to_text(valor), 2000)
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn entidades_nomeadas_e_numericas() {
        assert_eq!(
            decode_html_entities("A&amp;B &ccedil;&#227;o &#x41;"),
            "A&B ção A"
        );
        assert_eq!(decode_html_entities("&desconhecida;"), "&desconhecida;");
    }

    #[test]
    fn html_vira_texto_sem_script() {
        let html = "<p>Olá <b>mundo</b></p><script>alert(1)</script><style>x{}</style> fim";
        assert_eq!(html_to_text(html), "Olá mundo fim");
    }

    #[test]
    fn identidade_remove_acentos_e_pontuacao() {
        assert_eq!(
            normalize_identity_text("  AÇÃO nº 1.234 — Teste! "),
            "acao n 1 234 teste"
        );
        assert_eq!(normalize_identity_text("São Paulo"), "sao paulo");
        assert_eq!(normalize_identity_text("AÇÃO Nº 1ª"), "acao n 1");
        assert_eq!(
            normalize_identity_text("A\u{0301}cao"),
            "acao",
            "marca combinante NFD é removida"
        );
    }

    #[test]
    fn bloco_aberto_nao_e_removido_ate_o_fim() {
        assert_eq!(html_to_text("<p>Antes</p><script>sem fim"), "Antes sem fim");
    }

    #[test]
    fn colapso_limita_por_caracteres() {
        assert_eq!(collapse_whitespace("a\n\n b\tc", 100), "a b c");
        assert_eq!(collapse_whitespace("áéíõúabc", 3), "áéí");
    }

    #[test]
    fn s1_remove_tagged_blocks_preserva_alinhamento_unicode_i_turco_e_evita_quadratico() {
        // '\u{0130}' (İ) expande em to_lowercase() para 2 chars, mas não pode
        // desalinhar índices ao remover <script>...</script>.
        let com_i_turco = "İİİ<p>Antes</p><SCRIPT>secret()</SCRIPT><p>Depois</p>";
        assert_eq!(html_to_text(com_i_turco), "İİİ Antes Depois");

        // Grande volume de <script> não fechados deve executar em tempo linear.
        let mut grande = String::with_capacity(40_000);
        for _ in 0..4_000 {
            grande.push_str("<script>x");
        }
        let resultado = remove_tagged_blocks(&grande, &["script", "style"]);
        assert_eq!(resultado.len(), grande.len());
    }
}
