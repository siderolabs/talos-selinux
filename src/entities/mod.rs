use crate::entities::statement::EntityStatement;

pub(crate) mod extension;
pub(crate) mod statement;
pub(crate) mod system;

/// Something that contributes statements to the policy: a service that ships
/// with Talos, or with one of its extensions.
pub(crate) trait Entity {
    /// The statements this entity contributes.
    fn statements(&self) -> Vec<EntityStatement>;
}
