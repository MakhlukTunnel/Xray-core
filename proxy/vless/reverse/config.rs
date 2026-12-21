use super::config_pb::Control;
use crate::common::net::{Address, Destination};
use rand::RngCore;

impl Control {
    /// Go `Control.FillInRandom`: 1..=64 random bytes
    /// (`dice.Roll(64) + 1`).
    pub fn fill_in_random(&mut self) {
        let length = crate::common::dice::roll(64) + 1;
        self.random = vec![0u8; length];
        rand::thread_rng().fill_bytes(&mut self.random);
    }
}

/// Go `internalDomain`: the control session targets UDP `reverse:0`.
pub const INTERNAL_DOMAIN: &str = "reverse";

/// Go `isInternalDomain`.
pub fn is_internal_domain(dest: &Destination) -> bool {
    matches!(&dest.address, Address::Domain(domain) if domain == INTERNAL_DOMAIN)
}

#[cfg(test)]
mod tests {
    use super::super::config_pb::ControlState;
    use super::*;
    use prost::Message;

    #[test]
    fn control_round_trips_and_random_is_bounded() {
        for state in [ControlState::Active, ControlState::Drain] {
            let mut control = Control {
                state: state as i32,
                random: Vec::new(),
            };
            control.fill_in_random();
            assert!((1..=64).contains(&control.random.len()));
            let decoded = Control::decode(control.encode_to_vec().as_slice()).unwrap();
            assert_eq!(decoded.state_enum(), state);
            assert_eq!(decoded.random, control.random);
        }
    }

    #[test]
    fn internal_domain_matches_go() {
        assert!(is_internal_domain(&Destination::from_domain_port(
            "reverse", 0
        )));
        assert!(!is_internal_domain(&Destination::from_domain_port(
            "Reverse", 0
        )));
        assert!(!is_internal_domain(&Destination::from_domain_port(
            "reverse.example",
            0
        )));
    }
}
