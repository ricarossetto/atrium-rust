//! Listas com item sem id, ou com id repetido, na exclusão do processo `p-pai`.

use serde_json::{json, Value};

/// Nome, lista antiga, lista enviada e títulos que outra pessoa vê depois.
pub type Case = (&'static str, Value, Value, Vec<&'static str>);

pub fn cases() -> Vec<Case> {
    let linked = |title: &str| json!({ "title": title, "processId": "p-pai" });
    let free = |title: &str| json!({ "title": title });
    vec![
        (
            "editar e desvincular",
            json!([linked("L")]),
            json!([free("L2")]),
            vec![],
        ),
        (
            "só editar",
            json!([linked("L")]),
            json!([linked("L2")]),
            vec![],
        ),
        (
            "só desvincular",
            json!([linked("L")]),
            json!([free("L")]),
            vec![],
        ),
        (
            "reordenar",
            json!([free("C"), linked("L"), free("D")]),
            json!([free("D"), linked("L"), free("C")]),
            vec!["D", "C"],
        ),
        (
            "reordenar e desvincular",
            json!([free("C"), linked("L")]),
            json!([free("L"), free("C")]),
            vec!["C"],
        ),
        (
            "um comum intacto e um afetado editado",
            json!([free("C"), linked("L")]),
            json!([free("C"), free("L2")]),
            vec!["C"],
        ),
        (
            "comum editado e afetado intacto",
            json!([free("C"), linked("L")]),
            json!([free("C2"), free("L")]),
            vec!["C2"],
        ),
        (
            "comum editado e afetado ainda ligado",
            json!([free("C"), linked("L")]),
            json!([free("C2"), linked("L")]),
            vec!["C2"],
        ),
        (
            "novo com o afetado intacto",
            json!([linked("L")]),
            json!([free("L"), free("Novo")]),
            vec!["Novo"],
        ),
        (
            "novo com o afetado editado: ambíguo, os dois ficam particulares",
            json!([linked("L")]),
            json!([free("L2"), free("Novo")]),
            vec![],
        ),
        (
            "textos iguais: só um continua comum",
            json!([free("X"), linked("X")]),
            json!([free("X"), free("X")]),
            vec!["X"],
        ),
        (
            "afetado editado para o texto do comum",
            json!([free("C"), linked("L")]),
            json!([free("C"), free("C")]),
            vec!["C"],
        ),
        (
            "afetado ganha id ao ser editado",
            json!([free("C"), linked("L")]),
            json!([free("C"), { "id": "n", "title": "L2" }]),
            vec!["C"],
        ),
        (
            "lista que a exclusão não afeta",
            json!([free("C")]),
            json!([free("C2"), free("Novo")]),
            vec!["C2", "Novo"],
        ),
        (
            "id próprio identifica a origem",
            json!([{ "id": "c", "title": "C" }, linked("L")]),
            json!([{ "id": "c", "title": "C2" }, free("L2")]),
            vec!["C2"],
        ),
        (
            "id repetido, afetado editado",
            json!([{ "id": "d", "title": "C" }, { "id": "d", "title": "L", "processId": "p-pai" }]),
            json!([{ "id": "d", "title": "C" }, { "id": "d", "title": "L2" }]),
            vec!["C"],
        ),
        (
            "afetado com id perde o id",
            json!([{ "id": "d", "title": "L", "processId": "p-pai" }]),
            json!([free("L2")]),
            vec![],
        ),
    ]
}
