using CrypTool.PluginBase;
using System.ComponentModel;

namespace CrypTool.Plugins.TLS13Alert
{
    public enum TLS13AlertAction
    {
        Build,
        Parse
    }

    public enum TLS13AlertDescription
    {
        CloseNotify,
        UnexpectedMessage,
        BadRecordMac,
        RecordOverflow,
        HandshakeFailure,
        BadCertificate,
        UnsupportedCertificate,
        CertificateRevoked,
        CertificateExpired,
        CertificateUnknown,
        IllegalParameter,
        UnknownCa,
        AccessDenied,
        DecodeError,
        DecryptError,
        ProtocolVersion,
        InsufficientSecurity,
        InternalError,
        InappropriateFallback,
        UserCanceled,
        MissingExtension,
        UnsupportedExtension,
        UnrecognizedName,
        BadCertificateStatusResponse,
        UnknownPskIdentity,
        CertificateRequired,
        NoApplicationProtocol
    }

    public class TLS13AlertSettings : ISettings
    {
        private TLS13AlertAction action = TLS13AlertAction.Build;
        private TLS13AlertDescription alertDescription =
            TLS13AlertDescription.CloseNotify;

        [TaskPane("Action",
            "Build or parse a two-byte TLS 1.3 Alert payload.",
            null, 0, false, ControlType.ComboBox,
            new string[] { "Build", "Parse" })]
        public TLS13AlertAction Action
        {
            get { return action; }
            set
            {
                action = value;
                OnPropertyChanged("Action");
            }
        }

        [TaskPane("Alert Description",
            "RFC 8446 AlertDescription used when Action is Build.",
            null, 1, false, ControlType.ComboBox,
            new string[]
            {
                "close_notify", "unexpected_message", "bad_record_mac",
                "record_overflow", "handshake_failure", "bad_certificate",
                "unsupported_certificate", "certificate_revoked",
                "certificate_expired", "certificate_unknown",
                "illegal_parameter", "unknown_ca", "access_denied",
                "decode_error", "decrypt_error", "protocol_version",
                "insufficient_security", "internal_error",
                "inappropriate_fallback", "user_canceled",
                "missing_extension", "unsupported_extension",
                "unrecognized_name", "bad_certificate_status_response",
                "unknown_psk_identity", "certificate_required",
                "no_application_protocol"
            })]
        public TLS13AlertDescription AlertDescription
        {
            get { return alertDescription; }
            set
            {
                alertDescription = value;
                OnPropertyChanged("AlertDescription");
            }
        }

        public event PropertyChangedEventHandler PropertyChanged;

        public void Initialize()
        {
        }

        private void OnPropertyChanged(string name)
        {
            if (PropertyChanged != null)
            {
                PropertyChanged(this, new PropertyChangedEventArgs(name));
            }
        }
    }
}
