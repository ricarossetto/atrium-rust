//! Validação de estado com o domínio real (`atrium-core`).
//!
//! Substitui o validador de referência na fronteira HTTP: chama
//! `atrium_core::validate_state` (coleções, limites, cálculos, chaves perigosas
//! e schema) e mapeia `FutureSchema` para HTTP 422 e demais recusas para 400.
//! A sanitização (`atrium_core::sanitize_state`) é aplicada na fronteira antes
//! de gravar/devolver o estado, espelhando `sanitizeArray` do Senda.

use atrium_core::CoreError;
use serde_json::Value;

use crate::ports::SCHEMA_VERSION;
use crate::ports::{StateValidationError, StateValidator};

/// Validador de domínio real (schema 12).
#[derive(Debug, Default)]
pub struct CoreStateValidator;

fn parse_version_number(raw: &Value) -> Option<f64> {
    match raw {
        Value::Number(number) => number.as_f64(),
        Value::String(text) => {
            if text.trim().is_empty() {
                Some(0.0)
            } else {
                text.trim().parse::<f64>().ok()
            }
        }
        _ => None,
    }
}

fn future_version_in(state: &Value) -> Option<u64> {
    let object = state.as_object()?;
    let mut max_future: Option<u64> = None;
    for key in ["schemaVersion", "version", "dataVersion"] {
        let Some(raw) = object.get(key).filter(|value| !value.is_null()) else {
            continue;
        };
        let Some(parsed) = parse_version_number(raw) else {
            continue;
        };
        if !parsed.is_finite() || parsed < 0.0 || parsed.fract() != 0.0 {
            continue;
        }
        let found = parsed as u64;
        if found > u64::from(SCHEMA_VERSION) {
            max_future = Some(max_future.map_or(found, |current| current.max(found)));
        }
    }
    max_future
}

fn outdated_version_in(state: &Value) -> Option<u64> {
    let object = state.as_object()?;
    for key in ["schemaVersion", "version", "dataVersion"] {
        let Some(raw) = object.get(key).filter(|value| !value.is_null()) else {
            continue;
        };
        let Some(parsed) = parse_version_number(raw) else {
            continue;
        };
        if !parsed.is_finite() || parsed < 0.0 || parsed.fract() != 0.0 {
            continue;
        }
        let found = parsed as u64;
        if found < u64::from(SCHEMA_VERSION) {
            return Some(found);
        }
    }
    None
}

impl StateValidator for CoreStateValidator {
    fn validate(&self, state: &Value) -> Result<(), StateValidationError> {
        if !state.is_object() {
            return Err(StateValidationError::Invalid(
                "O estado da aplicação não é um objeto JSON válido.".to_string(),
            ));
        }
        if let Some(found_version) = future_version_in(state) {
            return Err(StateValidationError::FutureSchema { found_version });
        }
        if let Some(found_version) = outdated_version_in(state) {
            return Err(StateValidationError::Invalid(format!(
                "Schema desatualizado (schema {found_version} < {SCHEMA_VERSION}). \
                 Migração pendente: envie o estado no schema {SCHEMA_VERSION}."
            )));
        }
        match atrium_core::validate_state(state, None) {
            Ok(_) => Ok(()),
            Err(CoreError::FutureSchema { found, .. }) => Err(StateValidationError::FutureSchema {
                found_version: u64::from(found),
            }),
            Err(error) => Err(StateValidationError::Invalid(error.to_string())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn valida_schema_futuro_e_estado_minimo() {
        let validator = CoreStateValidator;
        assert!(validator
            .validate(&json!({ "schemaVersion": 12, "tasks": [] }))
            .is_ok());
        assert!(matches!(
            validator.validate(&json!({ "schemaVersion": 13 })),
            Err(StateValidationError::FutureSchema { found_version: 13 })
        ));
        assert!(matches!(
            validator.validate(&json!({ "dataVersion": 99 })),
            Err(StateValidationError::FutureSchema { found_version: 99 })
        ));
        assert!(matches!(
            validator.validate(&json!({ "schemaVersion": 12, "tasks": {} })),
            Err(StateValidationError::Invalid(_))
        ));
        assert!(matches!(
            validator.validate(&json!({ "schemaVersion": 11, "settings": {} })),
            Err(StateValidationError::Invalid(message)) if message.contains("desatualizado")
        ));
        assert!(matches!(validator.validate(&json!({ "ok": true })), Ok(())));
        assert!(matches!(
            validator.validate(&json!({ "schemaVersion": 12, "settings": { "__proto__": 1 } })),
            Err(StateValidationError::Invalid(_))
        ));
    }
}
