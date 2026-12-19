using System;

namespace CrypTool.Plugins.TLSShared
{
    public enum TLS13NamedGroup
    {
        Secp256r1,
        Secp384r1
    }

    public static class TLS13NamedGroupInfo
    {
        public static int GetCodePoint(TLS13NamedGroup namedGroup)
        {
            switch (namedGroup)
            {
                case TLS13NamedGroup.Secp256r1:
                    return TLS13Constants.NamedGroupSecp256r1;

                case TLS13NamedGroup.Secp384r1:
                    return TLS13Constants.NamedGroupSecp384r1;

                default:
                    throw new ArgumentOutOfRangeException("namedGroup");
            }
        }

        public static string GetCurveName(TLS13NamedGroup namedGroup)
        {
            switch (namedGroup)
            {
                case TLS13NamedGroup.Secp256r1:
                    return "secp256r1";

                case TLS13NamedGroup.Secp384r1:
                    return "secp384r1";

                default:
                    throw new ArgumentOutOfRangeException("namedGroup");
            }
        }

        public static string GetDisplayName(TLS13NamedGroup namedGroup)
        {
            switch (namedGroup)
            {
                case TLS13NamedGroup.Secp256r1:
                    return "secp256r1 (P-256)";

                case TLS13NamedGroup.Secp384r1:
                    return "secp384r1 (P-384)";

                default:
                    throw new ArgumentOutOfRangeException("namedGroup");
            }
        }

        public static int GetPublicPointLength(TLS13NamedGroup namedGroup)
        {
            switch (namedGroup)
            {
                case TLS13NamedGroup.Secp256r1:
                    return 65;

                case TLS13NamedGroup.Secp384r1:
                    return 97;

                default:
                    throw new ArgumentOutOfRangeException("namedGroup");
            }
        }

        public static int GetSharedSecretLength(TLS13NamedGroup namedGroup)
        {
            switch (namedGroup)
            {
                case TLS13NamedGroup.Secp256r1:
                    return 32;

                case TLS13NamedGroup.Secp384r1:
                    return 48;

                default:
                    throw new ArgumentOutOfRangeException("namedGroup");
            }
        }

        public static TLS13NamedGroup FromCodePoint(int codePoint)
        {
            switch (codePoint)
            {
                case TLS13Constants.NamedGroupSecp256r1:
                    return TLS13NamedGroup.Secp256r1;

                case TLS13Constants.NamedGroupSecp384r1:
                    return TLS13NamedGroup.Secp384r1;

                default:
                    throw new ArgumentException(
                        "Unsupported TLS 1.3 named group: 0x" +
                        codePoint.ToString("X4") + ".",
                        "codePoint");
            }
        }
    }
}
