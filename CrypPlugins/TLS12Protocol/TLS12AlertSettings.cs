using System.ComponentModel;
using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;

namespace CrypTool.Plugins.TLSRecordProtocol
{
    public enum AlertLevel
    {
        Warning,
        Fatal
    }

    public enum AlertDescription
    {
        CloseNotify,
        UnexpectedMessage,
        BadRecordMac,
        DecryptionFailedReserved,
        RecordOverflow,
        DecompressionFailure,
        HandshakeFailure,
        NoCertificateReserved,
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
        ExportRestrictionReserved,
        ProtocolVersion,
        InsufficientSecurity,
        InternalError,
        UserCanceled,
        NoRenegotiation,
        UnsupportedExtension
    }

    public class TLS12AlertSettings : ISettings
    {
        private AlertLevel _level = AlertLevel.Warning;
        private AlertDescription _description = AlertDescription.CloseNotify;

        [TaskPane("Alert Level (警告等級)", "選擇此警告是普通警告(Warning)還是致命錯誤(Fatal)", null, 1, false, ControlType.ComboBox, new string[] { "Warning (1)", "Fatal (2)" })]
        public AlertLevel Level
        {
            get { return _level; }
            set
            {
                if (_level != value)
                {
                    _level = value;
                    OnPropertyChanged("Level");
                }
            }
        }

        [TaskPane("Alert Description (錯誤描述)", "選擇 RFC 5246 定義的具體錯誤代碼", null, 2, false, ControlType.ComboBox, new string[] {
            "close_notify (0)",
            "unexpected_message (10)",
            "bad_record_mac (20)",
            "decryption_failed_RESERVED (21)",
            "record_overflow (22)",
            "decompression_failure (30)",
            "handshake_failure (40)",
            "no_certificate_RESERVED (41)",
            "bad_certificate (42)",
            "unsupported_certificate (43)",
            "certificate_revoked (44)",
            "certificate_expired (45)",
            "certificate_unknown (46)",
            "illegal_parameter (47)",
            "unknown_ca (48)",
            "access_denied (49)",
            "decode_error (50)",
            "decrypt_error (51)",
            "export_restriction_RESERVED (60)",
            "protocol_version (70)",
            "insufficient_security (71)",
            "internal_error (80)",
            "user_canceled (90)",
            "no_renegotiation (100)",
            "unsupported_extension (110)"
        })]
        public AlertDescription Description
        {
            get { return _description; }
            set
            {
                if (_description != value)
                {
                    _description = value;
                    OnPropertyChanged("Description");
                }
            }
        }

        public event PropertyChangedEventHandler PropertyChanged;
        public void Initialize() { }

        protected void OnPropertyChanged(string name)
        {
            EventsHelper.PropertyChanged(PropertyChanged, this, new PropertyChangedEventArgs(name));
        }
    }
}