//! Listas com item sem id, ou com id repetido, na exclusão do processo `p-pai`.

use serde_json::{json, Value};

pub struct Case {
    pub name: &'static str,
    pub old: Value,
    /// Lista enviada. `de` diz qual item antigo é aquele: [`Case::sent`] o troca
    /// pelo id que o item recebeu ao abrir, ou só o tira.
    list: Value,
    /// Títulos que outra pessoa vê depois; `None` é gravação recusada.
    pub others: Option<Vec<&'static str>>,
    /// O mesmo, quando quem grava não manda os ids.
    pub others_without_ids: Option<Vec<&'static str>>,
}

impl Case {
    pub fn sent(&self, opened: &Value, with_ids: bool) -> Value {
        let mut list = self.list.clone();
        for item in list.as_array_mut().expect("lista") {
            let origin = item.as_object_mut().expect("item").remove("de");
            if let (true, Some(origin)) = (with_ids, origin) {
                item["id"] = opened[origin.as_u64().expect("posição") as usize]["id"].clone();
            }
        }
        list
    }
}

pub fn cases() -> Vec<Case> {
    let linked = |title: &str| json!({ "title": title, "processId": "p-pai" });
    let free = |title: &str| json!({ "title": title });
    let from = |origin: usize, mut item: Value| {
        item["de"] = json!(origin);
        item
    };
    let case = |name, old, list, others, others_without_ids| Case {
        name,
        old,
        list,
        others,
        others_without_ids,
    };
    vec![
        case(
            "editar e desvincular",
            json!([linked("L")]),
            json!([from(0, free("L2"))]),
            Some(vec![]),
            None,
        ),
        case(
            "só editar",
            json!([linked("L")]),
            json!([from(0, linked("L2"))]),
            Some(vec![]),
            None,
        ),
        case(
            "só desvincular",
            json!([linked("L")]),
            json!([from(0, free("L"))]),
            Some(vec![]),
            None,
        ),
        case(
            "reordenar",
            json!([free("C"), linked("L"), free("D")]),
            json!([from(2, free("D")), from(1, linked("L")), from(0, free("C"))]),
            Some(vec!["D", "C"]),
            Some(vec!["D", "C"]),
        ),
        case(
            "reordenar e desvincular",
            json!([free("C"), linked("L")]),
            json!([from(1, free("L")), from(0, free("C"))]),
            Some(vec!["C"]),
            None,
        ),
        case(
            "um comum intacto e um afetado editado",
            json!([free("C"), linked("L")]),
            json!([from(0, free("C")), from(1, free("L2"))]),
            Some(vec!["C"]),
            None,
        ),
        case(
            "comum editado e afetado intacto",
            json!([free("C"), linked("L")]),
            json!([from(0, free("C2")), from(1, free("L"))]),
            Some(vec!["C2"]),
            None,
        ),
        case(
            "comum editado e afetado ainda ligado",
            json!([free("C"), linked("L")]),
            json!([from(0, free("C2")), from(1, linked("L"))]),
            Some(vec!["C2"]),
            Some(vec!["C2"]),
        ),
        case(
            "novo com o afetado intacto",
            json!([linked("L")]),
            json!([from(0, free("L")), free("Novo")]),
            Some(vec!["Novo"]),
            None,
        ),
        case(
            "novo com o afetado editado",
            json!([linked("L")]),
            json!([from(0, free("L2")), free("Novo")]),
            Some(vec!["Novo"]),
            None,
        ),
        case(
            "textos iguais: só um continua comum",
            json!([free("X"), linked("X")]),
            json!([from(0, free("X")), from(1, free("X"))]),
            Some(vec!["X"]),
            None,
        ),
        case(
            "afetado editado para o texto do comum",
            json!([free("C"), linked("L")]),
            json!([from(0, free("C")), from(1, free("C"))]),
            Some(vec!["C"]),
            None,
        ),
        case(
            "afetado troca de id ao ser editado",
            json!([free("C"), linked("L")]),
            json!([from(0, free("C")), { "id": "n", "title": "L2" }]),
            None,
            None,
        ),
        case(
            "lista que a exclusão não afeta",
            json!([free("C")]),
            json!([from(0, free("C2")), free("Novo")]),
            Some(vec!["C2", "Novo"]),
            Some(vec!["C2", "Novo"]),
        ),
        case(
            "id próprio identifica a origem",
            json!([{ "id": "c", "title": "C" }, linked("L")]),
            json!([{ "id": "c", "title": "C2" }, from(1, free("L2"))]),
            Some(vec!["C2"]),
            None,
        ),
        case(
            "id repetido, afetado editado",
            json!([{ "id": "d", "title": "C" }, { "id": "d", "title": "L", "processId": "p-pai" }]),
            json!([from(0, free("C")), from(1, free("L2"))]),
            Some(vec!["C"]),
            None,
        ),
        case(
            "id repetido reenviado repetido",
            json!([{ "id": "d", "title": "C" }, { "id": "d", "title": "L", "processId": "p-pai" }]),
            json!([{ "id": "d", "title": "C" }, { "id": "d", "title": "L2" }]),
            None,
            None,
        ),
        case(
            "afetado com id perde o id",
            json!([{ "id": "d", "title": "L", "processId": "p-pai" }]),
            json!([free("L2")]),
            None,
            None,
        ),
        case(
            "afetado sai e nada entra",
            json!([free("C"), linked("L")]),
            json!([from(0, free("C"))]),
            Some(vec!["C"]),
            Some(vec!["C"]),
        ),
    ]
}
