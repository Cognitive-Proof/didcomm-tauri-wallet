//! Where a message to a DID goes: straight to its endpoint, or through its mediators.

use crate::did::{DidDoc, DidResolver};

/// Where a message to a peer goes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Route {
    /// The transport URI (http, https, ws, wss).
    pub uri: String,
    /// Mediators' keys, first hop first, for [`crate::envelope::wrap_in_forwards`].
    pub routing_keys: Vec<String>,
}

/// Find the transport endpoint and routing keys of a DID document's DIDComm v2 services: the first whose URI is `usable`.
/// A service whose URI is a DID (a mediator's routing DID) routes through that DID: its endpoint, with its key agreement
/// key as the first routing key.
pub fn route_to(doc: &DidDoc, resolver: &dyn DidResolver, usable: impl Fn(&str) -> bool) -> Option<Route> {
    for service in doc.didcomm_v2_services() {
        if service.uri.starts_with("did:") {
            let Ok(mediator) = resolver.resolve(&service.uri) else { continue };
            let Some(key) = mediator.x25519_key_agreements().first().map(|vm| vm.id.clone()) else { continue };
            if let Some(mediator_service) = mediator.didcomm_v2_services().into_iter().find(|s| usable(&s.uri)) {
                let mut routing_keys = vec![key];
                routing_keys.extend(mediator_service.routing_keys.iter().cloned());
                routing_keys.extend(service.routing_keys.iter().cloned());
                return Some(Route { uri: mediator_service.uri.clone(), routing_keys });
            }
        } else if usable(&service.uri) {
            return Some(Route { uri: service.uri.clone(), routing_keys: service.routing_keys.clone() });
        }
    }
    None
}
