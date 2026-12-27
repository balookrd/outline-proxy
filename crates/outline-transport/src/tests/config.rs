use super::TransportMode;

#[test]
fn from_str_accepts_only_xhttp_modes() {
    assert_eq!("xhttp_h1".parse::<TransportMode>().unwrap(), TransportMode::XhttpH1);
    assert_eq!("xhttp_h2".parse::<TransportMode>().unwrap(), TransportMode::XhttpH2);
    assert_eq!("xhttp_h3".parse::<TransportMode>().unwrap(), TransportMode::XhttpH3);
}

#[test]
fn from_str_rejects_removed_websocket_aliases() {
    for mode in ["ws_h1", "ws_h2", "ws_h3", "http1", "h1", "h2", "h3", "quic", "h4"] {
        assert!(
            mode.parse::<TransportMode>().is_err(),
            "`{mode}` must no longer parse into a TransportMode",
        );
    }
}

#[test]
fn deserialize_accepts_only_xhttp_modes() {
    use serde::Deserialize;
    use serde::de::IntoDeserializer;
    use serde::de::value::{Error as DeError, StrDeserializer};

    let canonical =
        TransportMode::deserialize::<StrDeserializer<DeError>>("xhttp_h1".into_deserializer())
            .unwrap();
    assert_eq!(canonical, TransportMode::XhttpH1);
}

#[test]
fn deserialize_rejects_removed_websocket_aliases() {
    use serde::Deserialize;
    use serde::de::IntoDeserializer;
    use serde::de::value::{Error as DeError, StrDeserializer};

    for mode in ["ws_h1", "ws_h2", "ws_h3", "http1", "h1", "h2", "h3"] {
        assert!(
            TransportMode::deserialize::<StrDeserializer<DeError>>(mode.into_deserializer())
                .is_err(),
            "`{mode}` must no longer deserialize into a TransportMode",
        );
    }
}

#[test]
fn display_round_trips_xhttp_modes() {
    for mode in [TransportMode::XhttpH1, TransportMode::XhttpH2, TransportMode::XhttpH3] {
        assert_eq!(mode.to_string().parse::<TransportMode>().unwrap(), mode);
    }
}
