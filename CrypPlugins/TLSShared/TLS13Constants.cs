namespace CrypTool.Plugins.TLSShared
{
    public static class TLS13Constants
    {
        public const int LegacyVersion = 0x0303;
        public const int Version = 0x0304;

        public const byte HandshakeTypeClientHello = 0x01;
        public const byte HandshakeTypeServerHello = 0x02;
        public const byte HandshakeTypeEncryptedExtensions = 0x08;
        public const byte HandshakeTypeCertificate = 0x0B;
        public const byte HandshakeTypeCertificateVerify = 0x0F;
        public const byte HandshakeTypeFinished = 0x14;

        public const int CipherSuiteTlsAes128GcmSha256 = 0x1301;
        public const int CipherSuiteTlsAes256GcmSha384 = 0x1302;

        public const int NamedGroupSecp256r1 = 0x0017;
        public const int NamedGroupSecp384r1 = 0x0018;

        public const int ExtensionServerName = 0x0000;
        public const int ExtensionSupportedGroups = 0x000A;
        public const int ExtensionSignatureAlgorithms = 0x000D;
        public const int ExtensionSupportedVersions = 0x002B;
        public const int ExtensionKeyShare = 0x0033;

        public const int SignatureSchemeEcdsaSecp256r1Sha256 = 0x0403;
        public const int SignatureSchemeEcdsaSecp384r1Sha384 = 0x0503;

        public static string GetCipherSuiteName(int value)
        {
            switch (value)
            {
                case CipherSuiteTlsAes128GcmSha256:
                    return "TLS_AES_128_GCM_SHA256";

                case CipherSuiteTlsAes256GcmSha384:
                    return "TLS_AES_256_GCM_SHA384";

                default:
                    return "unknown";
            }
        }

        public static string GetNamedGroupName(int value)
        {
            switch (value)
            {
                case NamedGroupSecp256r1:
                    return "secp256r1";

                case NamedGroupSecp384r1:
                    return "secp384r1";

                default:
                    return "unknown";
            }
        }

        public static string GetSignatureSchemeName(int value)
        {
            switch (value)
            {
                case SignatureSchemeEcdsaSecp256r1Sha256:
                    return "ecdsa_secp256r1_sha256";

                case SignatureSchemeEcdsaSecp384r1Sha384:
                    return "ecdsa_secp384r1_sha384";

                default:
                    return "unknown";
            }
        }
    }
}
