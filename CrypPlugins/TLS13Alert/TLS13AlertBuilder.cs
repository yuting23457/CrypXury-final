using System;

namespace CrypTool.Plugins.TLS13Alert
{
    public sealed class TLS13AlertResult
    {
        public byte[] AlertBytes { get; internal set; }
        public int AlertLevelCode { get; internal set; }
        public int AlertDescriptionCode { get; internal set; }
        public string AlertDescriptionName { get; internal set; }
        public bool IsClosureAlert { get; internal set; }
        public bool IsFatalAlert { get; internal set; }
        public string AlertSummary { get; internal set; }
    }

    public static class TLS13AlertBuilder
    {
        public const byte WarningLevel = 1;
        public const byte FatalLevel = 2;

        private sealed class AlertDescriptionInfo
        {
            public TLS13AlertDescription Selection { get; private set; }
            public int Code { get; private set; }
            public string Name { get; private set; }
            public bool IsClosure { get; private set; }

            public AlertDescriptionInfo(
                TLS13AlertDescription selection,
                int code,
                string name,
                bool isClosure)
            {
                Selection = selection;
                Code = code;
                Name = name;
                IsClosure = isClosure;
            }
        }

        private static readonly AlertDescriptionInfo[] DescriptionInfos =
        {
            new AlertDescriptionInfo(TLS13AlertDescription.CloseNotify, 0, "close_notify", true),
            new AlertDescriptionInfo(TLS13AlertDescription.UnexpectedMessage, 10, "unexpected_message", false),
            new AlertDescriptionInfo(TLS13AlertDescription.BadRecordMac, 20, "bad_record_mac", false),
            new AlertDescriptionInfo(TLS13AlertDescription.RecordOverflow, 22, "record_overflow", false),
            new AlertDescriptionInfo(TLS13AlertDescription.HandshakeFailure, 40, "handshake_failure", false),
            new AlertDescriptionInfo(TLS13AlertDescription.BadCertificate, 42, "bad_certificate", false),
            new AlertDescriptionInfo(TLS13AlertDescription.UnsupportedCertificate, 43, "unsupported_certificate", false),
            new AlertDescriptionInfo(TLS13AlertDescription.CertificateRevoked, 44, "certificate_revoked", false),
            new AlertDescriptionInfo(TLS13AlertDescription.CertificateExpired, 45, "certificate_expired", false),
            new AlertDescriptionInfo(TLS13AlertDescription.CertificateUnknown, 46, "certificate_unknown", false),
            new AlertDescriptionInfo(TLS13AlertDescription.IllegalParameter, 47, "illegal_parameter", false),
            new AlertDescriptionInfo(TLS13AlertDescription.UnknownCa, 48, "unknown_ca", false),
            new AlertDescriptionInfo(TLS13AlertDescription.AccessDenied, 49, "access_denied", false),
            new AlertDescriptionInfo(TLS13AlertDescription.DecodeError, 50, "decode_error", false),
            new AlertDescriptionInfo(TLS13AlertDescription.DecryptError, 51, "decrypt_error", false),
            new AlertDescriptionInfo(TLS13AlertDescription.ProtocolVersion, 70, "protocol_version", false),
            new AlertDescriptionInfo(TLS13AlertDescription.InsufficientSecurity, 71, "insufficient_security", false),
            new AlertDescriptionInfo(TLS13AlertDescription.InternalError, 80, "internal_error", false),
            new AlertDescriptionInfo(TLS13AlertDescription.InappropriateFallback, 86, "inappropriate_fallback", false),
            new AlertDescriptionInfo(TLS13AlertDescription.UserCanceled, 90, "user_canceled", true),
            new AlertDescriptionInfo(TLS13AlertDescription.MissingExtension, 109, "missing_extension", false),
            new AlertDescriptionInfo(TLS13AlertDescription.UnsupportedExtension, 110, "unsupported_extension", false),
            new AlertDescriptionInfo(TLS13AlertDescription.UnrecognizedName, 112, "unrecognized_name", false),
            new AlertDescriptionInfo(TLS13AlertDescription.BadCertificateStatusResponse, 113, "bad_certificate_status_response", false),
            new AlertDescriptionInfo(TLS13AlertDescription.UnknownPskIdentity, 115, "unknown_psk_identity", false),
            new AlertDescriptionInfo(TLS13AlertDescription.CertificateRequired, 116, "certificate_required", false),
            new AlertDescriptionInfo(TLS13AlertDescription.NoApplicationProtocol, 120, "no_application_protocol", false)
        };

        public static TLS13AlertResult Build(
            TLS13AlertDescription description)
        {
            AlertDescriptionInfo info = FindBySelection(description);
            if (info == null)
            {
                throw new ArgumentException(
                    "The selected TLS 1.3 AlertDescription is unsupported.");
            }

            byte level = info.IsClosure ? WarningLevel : FatalLevel;
            return CreateResult(
                TLS13AlertAction.Build,
                level,
                info.Code,
                info.Name,
                info.IsClosure,
                !info.IsClosure);
        }

        public static TLS13AlertResult Parse(byte[] inputAlertBytes)
        {
            if (inputAlertBytes == null)
            {
                throw new ArgumentNullException("inputAlertBytes");
            }

            if (inputAlertBytes.Length != 2)
            {
                throw new ArgumentException(
                    "A TLS 1.3 Alert payload must contain exactly two bytes.");
            }

            int levelCode = inputAlertBytes[0];
            int descriptionCode = inputAlertBytes[1];
            AlertDescriptionInfo info = FindByCode(descriptionCode);
            bool known = info != null;
            bool closure = known && info.IsClosure;

            return CreateResult(
                TLS13AlertAction.Parse,
                levelCode,
                descriptionCode,
                known
                    ? info.Name
                    : "Unknown(" + descriptionCode + ")",
                closure,
                !closure);
        }

        public static string GetDescriptionName(int descriptionCode)
        {
            AlertDescriptionInfo info = FindByCode(descriptionCode);
            return info == null
                ? "Unknown(" + descriptionCode + ")"
                : info.Name;
        }

        public static int GetDescriptionCode(
            TLS13AlertDescription description)
        {
            AlertDescriptionInfo info = FindBySelection(description);
            if (info == null)
            {
                throw new ArgumentException(
                    "The selected TLS 1.3 AlertDescription is unsupported.");
            }

            return info.Code;
        }

        private static TLS13AlertResult CreateResult(
            TLS13AlertAction action,
            int levelCode,
            int descriptionCode,
            string descriptionName,
            bool isClosureAlert,
            bool isFatalAlert)
        {
            string levelName = GetLevelName(levelCode);
            return new TLS13AlertResult
            {
                AlertBytes = new[]
                {
                    (byte)levelCode,
                    (byte)descriptionCode
                },
                AlertLevelCode = levelCode,
                AlertDescriptionCode = descriptionCode,
                AlertDescriptionName = descriptionName,
                IsClosureAlert = isClosureAlert,
                IsFatalAlert = isFatalAlert,
                AlertSummary =
                    "TLS 1.3 Alert" + Environment.NewLine +
                    "Action: " + action + Environment.NewLine +
                    "Alert Level: " + levelName + " (" + levelCode + ")" +
                        Environment.NewLine +
                    "Alert Description: " + descriptionName + " (" +
                        descriptionCode + ")" + Environment.NewLine +
                    "Closure Alert: " + isClosureAlert + Environment.NewLine +
                    "Effective TLS 1.3 Fatal: " + isFatalAlert
            };
        }

        private static AlertDescriptionInfo FindBySelection(
            TLS13AlertDescription description)
        {
            for (int i = 0; i < DescriptionInfos.Length; i++)
            {
                if (DescriptionInfos[i].Selection == description)
                {
                    return DescriptionInfos[i];
                }
            }

            return null;
        }

        private static AlertDescriptionInfo FindByCode(int descriptionCode)
        {
            for (int i = 0; i < DescriptionInfos.Length; i++)
            {
                if (DescriptionInfos[i].Code == descriptionCode)
                {
                    return DescriptionInfos[i];
                }
            }

            return null;
        }

        private static string GetLevelName(int levelCode)
        {
            if (levelCode == WarningLevel)
            {
                return "warning";
            }

            if (levelCode == FatalLevel)
            {
                return "fatal";
            }

            return "Unknown";
        }
    }
}
