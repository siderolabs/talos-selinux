use crate::entities::statement::EntityStatement;

pub(crate) mod debug;
pub(crate) mod extension;
pub(crate) mod pod_features;
pub(crate) mod statement;
pub(crate) mod system;

/// Something that contributes statements to the policy.
pub(crate) trait Entity {
    /// The statements this entity contributes.
    fn statements(&self) -> Vec<EntityStatement>;
}
