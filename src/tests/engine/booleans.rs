// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! States of the policy's booleans: the ways the policy can be switched at
//! run time.

use std::{collections::HashMap, fmt::Display};

use strum::IntoEnumIterator;

use crate::{booleans::PolicyBoolean, object::PolicyObject};

/// A value for every one of the policy's booleans.
///
/// A state always covers every [`PolicyBoolean`], so it cannot fall out of
/// step with the booleans the policy has: a boolean added to the policy is
/// part of every state, and of the states [`every`](Self::every) yields, with
/// nothing to update here. The default is the state the policy boots into.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PolicyBooleanState {
    values: HashMap<PolicyBoolean, bool>,
}

impl Default for PolicyBooleanState {
    /// Each boolean in the state it starts in.
    fn default() -> Self {
        PolicyBooleanState {
            values: PolicyBoolean::iter()
                .map(|boolean| (boolean, boolean.definition().default_state()))
                .collect(),
        }
    }
}

impl PolicyBooleanState {
    /// Every state, 2^n of them for n booleans, counting up in binary from
    /// every boolean off: in state k, the i-th boolean is on when bit i of k
    /// is set.
    ///
    /// Lazy, but 2^n all the same.
    ///
    /// # Panics
    ///
    /// When there are more than 32 booleans, too many to count with.
    pub(crate) fn every() -> impl Iterator<Item = PolicyBooleanState> {
        let booleans: Vec<PolicyBoolean> = PolicyBoolean::iter().collect();
        let n = booleans.len();
        assert!(n < 33, "{n} booleans are too many to enumerate");

        (0..1u64 << n).map(move |bits| PolicyBooleanState {
            values: booleans
                .iter()
                .enumerate()
                .map(|(i, &boolean)| (boolean, bits & (1 << i) != 0))
                .collect(),
        })
    }

    /// This state, with `boolean` switched to `value`.
    #[allow(unused)]
    pub(crate) fn with(mut self, boolean: PolicyBoolean, value: bool) -> PolicyBooleanState {
        self.values.insert(boolean, value);
        self
    }

    /// Whether `boolean` is on.
    pub(crate) fn get(&self, boolean: PolicyBoolean) -> bool {
        self.values[&boolean]
    }

    /// Each boolean and its value, in the order [`PolicyBoolean`] declares
    /// them.
    pub(crate) fn iter(&self) -> impl Iterator<Item = (PolicyBoolean, bool)> + '_ {
        PolicyBoolean::iter().map(|boolean| (boolean, self.get(boolean)))
    }
}

impl Display for PolicyBooleanState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let values: Vec<String> = self
            .iter()
            .map(|(boolean, value)| format!("{boolean} {}", if value { "on" } else { "off" }))
            .collect();
        write!(f, "{}", values.join(", "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_is_each_combination_once() {
        let every: Vec<PolicyBooleanState> = PolicyBooleanState::every().collect();

        assert_eq!(every.len(), 1 << PolicyBoolean::iter().count());
        for (i, state) in every.iter().enumerate() {
            assert!(!every[..i].contains(state), "{state} appears twice");
        }
    }

    #[test]
    fn default_is_how_each_boolean_starts() {
        let state = PolicyBooleanState::default();
        for boolean in PolicyBoolean::iter() {
            assert_eq!(state.get(boolean), boolean.definition().default_state());
        }
    }

    #[test]
    fn with_switches_one_boolean() {
        let state = PolicyBooleanState::default();
        let on = state.clone().with(PolicyBoolean::PodTpm, true);

        assert!(on.get(PolicyBoolean::PodTpm));
        for boolean in PolicyBoolean::iter().filter(|&b| b != PolicyBoolean::PodTpm) {
            assert_eq!(on.get(boolean), state.get(boolean));
        }
    }

    #[test]
    fn shows_every_boolean_in_declaration_order() {
        let state = PolicyBooleanState::every().next().unwrap();
        assert_eq!(
            state.to_string(),
            "pod_cni off, pod_nvidia_gpu off, pod_neuron off, pod_kvm off, pod_tpm off, pod_cdi off"
        );
    }
}
