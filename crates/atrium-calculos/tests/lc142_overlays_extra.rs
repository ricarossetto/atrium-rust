use atrium_calculos::lc142_overlays::project_contribution_review;
use serde_json::json;

#[test]
fn project_contribution_review_com_livro_valido() {
    let review = json!({
        "version": 1,
        "source_sha256": "abc",
        "records": [
            {"competence": "2024-01", "amount": "1000.00", "currency": "BRL", "confirmed": true, "evidence": "evidência", "indicators": "", "excluded": false},
            {"competence": "2024-02", "amount": "1500.00", "currency": "BRL", "confirmed": true, "evidence": "evidência 2", "indicators": "", "excluded": false}
        ]
    });
    let projetados = project_contribution_review(&review).unwrap();
    assert_eq!(projetados.len(), 2);
    assert_eq!(projetados[0]["competence"], json!("2024-01"));
    assert_eq!(projetados[1]["competence"], json!("2024-02"));
}

#[test]
fn project_contribution_review_rejeita_registro_nao_revisado() {
    let review = json!({
        "version": 1,
        "records": [
            {"competence": "2024-01", "amount": "1000.00", "currency": "BRL", "confirmed": false, "evidence": "evidência", "indicators": "", "excluded": false}
        ]
    });
    assert!(project_contribution_review(&review).is_err());
}

#[test]
fn project_contribution_review_rejeita_duplicidade_de_competência() {
    let review = json!({
        "version": 1,
        "records": [
            {"competence": "2024-01", "amount": "1000.00", "currency": "BRL", "confirmed": true, "evidence": "evidência", "indicators": "", "excluded": false},
            {"competence": "2024-01", "amount": "2000.00", "currency": "BRL", "confirmed": true, "evidence": "evidência", "indicators": "", "excluded": false}
        ]
    });
    assert!(project_contribution_review(&review).is_err());
}
