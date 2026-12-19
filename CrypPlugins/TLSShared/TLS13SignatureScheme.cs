using System;

namespace CrypTool.Plugins.TLSShared
{
    public enum TLS13SignatureScheme
    {
        EcdsaSecp256r1Sha256,
        EcdsaSecp384r1Sha384
    }

    public sealed class TLS13SignatureSchemeParameters
    {
        public TLS13SignatureScheme SignatureScheme { get; internal set; }
        public int CodePoint { get; internal set; }
        public string Name { get; internal set; }
        public string CurveName { get; internal set; }
        public string CurveDisplayName { get; internal set; }
        public string CrypXuryCurveName { get; internal set; }
        public int CoordinateLength { get; internal set; }
        public string SignerAlgorithm { get; internal set; }
    }

    public static class TLS13SignatureSchemeInfo
    {
        public static TLS13SignatureSchemeParameters GetParameters(
            TLS13SignatureScheme signatureScheme)
        {
            switch (signatureScheme)
            {
                case TLS13SignatureScheme.EcdsaSecp256r1Sha256:
                    return Create(
                        signatureScheme,
                        TLS13Constants.SignatureSchemeEcdsaSecp256r1Sha256,
                        "ecdsa_secp256r1_sha256",
                        "secp256r1",
                        "secp256r1 / P-256",
                        "P256",
                        32,
                        "SHA-256withECDSA");

                case TLS13SignatureScheme.EcdsaSecp384r1Sha384:
                    return Create(
                        signatureScheme,
                        TLS13Constants.SignatureSchemeEcdsaSecp384r1Sha384,
                        "ecdsa_secp384r1_sha384",
                        "secp384r1",
                        "secp384r1 / P-384",
                        "P384",
                        48,
                        "SHA-384withECDSA");

                default:
                    throw new ArgumentOutOfRangeException("signatureScheme");
            }
        }

        public static bool ClientHelloOffersSignatureScheme(
            byte[] clientHelloBytes,
            int signatureSchemeCodePoint)
        {
            byte handshakeType;
            byte[] body;
            if (!TLSHandshakeEncoding.TryParseHandshakeMessage(
                    clientHelloBytes,
                    out handshakeType,
                    out body) ||
                handshakeType != TLS13Constants.HandshakeTypeClientHello)
            {
                throw new ArgumentException(
                    "ClientHelloBytes is not a complete client_hello Handshake message.");
            }

            int offset = 2 + 32;
            Require(body, offset, 1, "ClientHello legacy_session_id length");
            offset += 1 + body[offset];
            Require(body, offset, 2, "ClientHello cipher_suites length");
            int cipherSuitesLength = TLSBinary.ReadUInt16(body, offset);
            offset += 2 + cipherSuitesLength;
            Require(body, offset, 1, "ClientHello compression_methods length");
            offset += 1 + body[offset];
            Require(body, offset, 2, "ClientHello extensions length");
            int extensionsLength = TLSBinary.ReadUInt16(body, offset);
            offset += 2;
            Require(body, offset, extensionsLength, "ClientHello extensions");

            int end = offset + extensionsLength;
            while (offset < end)
            {
                Require(body, offset, 4, "ClientHello extension header");
                int type = TLSBinary.ReadUInt16(body, offset);
                int length = TLSBinary.ReadUInt16(body, offset + 2);
                offset += 4;
                Require(body, offset, length, "ClientHello extension data");
                if (type == TLS13Constants.ExtensionSignatureAlgorithms)
                {
                    if (length < 4)
                    {
                        throw new ArgumentException(
                            "ClientHello signature_algorithms extension is invalid.");
                    }

                    int vectorLength = TLSBinary.ReadUInt16(body, offset);
                    if (vectorLength != length - 2 || (vectorLength & 1) != 0)
                    {
                        throw new ArgumentException(
                            "ClientHello signature_algorithms vector is invalid.");
                    }

                    int schemeOffset = offset + 2;
                    int schemeEnd = schemeOffset + vectorLength;
                    while (schemeOffset < schemeEnd)
                    {
                        if (TLSBinary.ReadUInt16(body, schemeOffset) ==
                            signatureSchemeCodePoint)
                        {
                            return true;
                        }

                        schemeOffset += 2;
                    }

                    return false;
                }

                offset += length;
            }

            throw new ArgumentException(
                "ClientHello signature_algorithms extension is missing.");
        }

        private static TLS13SignatureSchemeParameters Create(
            TLS13SignatureScheme signatureScheme,
            int codePoint,
            string name,
            string curveName,
            string curveDisplayName,
            string crypXuryCurveName,
            int coordinateLength,
            string signerAlgorithm)
        {
            return new TLS13SignatureSchemeParameters
            {
                SignatureScheme = signatureScheme,
                CodePoint = codePoint,
                Name = name,
                CurveName = curveName,
                CurveDisplayName = curveDisplayName,
                CrypXuryCurveName = crypXuryCurveName,
                CoordinateLength = coordinateLength,
                SignerAlgorithm = signerAlgorithm
            };
        }

        private static void Require(
            byte[] data,
            int offset,
            int length,
            string fieldName)
        {
            if (data == null ||
                offset < 0 ||
                length < 0 ||
                offset > data.Length - length)
            {
                throw new ArgumentException("Malformed " + fieldName + ".");
            }
        }
    }
}
