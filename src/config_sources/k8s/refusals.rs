//! The objects one Kubernetes translation refuses, and the bound on its passes.
//!
//! A refused object must leave no trace in the published configuration, and
//! what it held can go to another object: a Service falls back to its Pods, a
//! route that lost a conflict comes back. So the snapshot is translated again
//! without the refused objects, until a pass refuses nothing.
//!
//! # Every refusal of a pass
//!
//! A pass costs a full translation, so it must not end at the first refusal.
//! Every phase of a pass goes on over the remaining objects after one of them
//! fails ([`collect_refusals`]), and a refused object leaves the pass at once,
//! so the others are judged as if it had never been in the snapshot. What only
//! exists once every object is translated (the mesh objects as a data plane
//! checks them, route tables, merged dispatch configurations, Pod workloads) is
//! judged after that, and only in a pass that refused nothing before it, because
//! a refused route may have kept another one off its claim.
//!
//! # Bound
//!
//! Refusing the winner of a route conflict gives its claim to the next route,
//! which can be refused in turn. At most [`MAX_EXACT_REFUSING_PASSES`] passes
//! may end that way, whatever they refused. The next one settles route
//! arbitration ([`SettledRouteArbitration`]): a claim it did not serve stays
//! withdrawn for the rest of the translation, so later passes only serve fewer
//! claims and each remaining kind of refusal ends within one more pass.
//! [`MAX_TRANSLATION_PASSES`] is the backstop behind that: a translation that
//! reaches it publishes nothing, and the last published configuration stays.
//!
//! Nothing is carried from one translation to the next, so the outcome depends
//! on the snapshot only.

use std::sync::Arc;

use super::gateway_api::{DispatchRefusalRound, SettledRouteArbitration};
use super::route_resource_admission::AdmittedPluginConfigs;
use super::{K8sAccumulator, K8sObject, K8sResourceKey, K8sTranslateError};

/// Refusing passes of one translation that may give the claims of a refused
/// route to another one. Snapshots need one or two; see the module
/// documentation.
const MAX_EXACT_REFUSING_PASSES: usize = 4;

/// Passes one translation may take in all. Settling needs far fewer: this only
/// keeps a defect in that reasoning from translating forever.
pub(super) const MAX_TRANSLATION_PASSES: usize = 16;

/// One object a pass refused, and why.
#[derive(Debug)]
pub(crate) struct ObjectRefusal {
    /// The exact object: two API versions of one kind and name are apart here,
    /// although the error does not tell them apart.
    pub(crate) object: K8sResourceKey,
    pub(crate) error: K8sTranslateError,
}

impl ObjectRefusal {
    pub(crate) fn new(object: &K8sObject, error: K8sTranslateError) -> Self {
        Self {
            object: K8sResourceKey::from_object(object),
            error,
        }
    }
}

/// Every object one pass refused. Never empty.
#[derive(Debug)]
pub(super) struct PassRefusals {
    first: Box<ObjectRefusal>,
    rest: Vec<ObjectRefusal>,
}

impl PassRefusals {
    /// `None` when nothing was refused.
    pub(super) fn from_refusals(refusals: Vec<ObjectRefusal>) -> Option<Self> {
        let mut refusals = refusals.into_iter();
        Some(Self {
            first: Box::new(refusals.next()?),
            rest: refusals.collect(),
        })
    }

    pub(super) fn into_first_error(self) -> K8sTranslateError {
        self.first.error
    }
}

impl IntoIterator for PassRefusals {
    type Item = ObjectRefusal;
    type IntoIter =
        std::iter::Chain<std::iter::Once<ObjectRefusal>, std::vec::IntoIter<ObjectRefusal>>;

    fn into_iter(self) -> Self::IntoIter {
        std::iter::once(*self.first).chain(self.rest)
    }
}

/// Run one phase of a pass over every object still in it. An object the phase
/// refuses leaves the pass, and the phase goes on with the next one.
pub(super) fn collect_refusals<'a>(
    objects: &mut Vec<&'a K8sObject>,
    refusals: &mut Vec<ObjectRefusal>,
    mut phase: impl FnMut(&'a K8sObject) -> Result<(), K8sTranslateError>,
) {
    objects.retain(|&object| match phase(object) {
        Ok(()) => true,
        Err(error) => {
            refusals.push(ObjectRefusal::new(object, error));
            false
        }
    });
}

/// What the passes of one translation hand to each other. Never kept beyond it.
#[derive(Default)]
pub(super) struct TranslationPasses {
    /// Passes so far that refused an object.
    refusing: usize,
    settled_route_arbitration: Option<Arc<SettledRouteArbitration>>,
    /// Generated plugin configs that passed their checks in an earlier pass.
    admitted_plugin_configs: Arc<AdmittedPluginConfigs>,
}

impl TranslationPasses {
    /// Whether the current pass settles route arbitration when it refuses an
    /// object.
    fn settles(&self) -> bool {
        self.refusing >= MAX_EXACT_REFUSING_PASSES
    }

    pub(super) fn settled_route_arbitration(&self) -> Option<Arc<SettledRouteArbitration>> {
        self.settled_route_arbitration.clone()
    }

    pub(super) fn admitted_plugin_configs(&self) -> Arc<AdmittedPluginConfigs> {
        Arc::clone(&self.admitted_plugin_configs)
    }

    /// How far the current pass goes in refusing merged dispatch
    /// configurations: the pass that settles must not leave one open.
    pub(super) fn dispatch_refusal_round(&self) -> DispatchRefusalRound {
        if self.settles() {
            DispatchRefusalRound::Final
        } else {
            DispatchRefusalRound::Exact
        }
    }

    /// End a pass that refused an object. Once settled, each further refusing
    /// pass settles again: it served a subset of the claims settled before, and
    /// one it withdrew must not come back either.
    pub(super) fn end_refusing(&mut self, acc: K8sAccumulator) {
        if self.settles() {
            self.settled_route_arbitration = Some(Arc::new(SettledRouteArbitration::capture(acc)));
        }
        self.refusing = self.refusing.saturating_add(1);
    }
}
