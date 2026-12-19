using System;

namespace CrypTool.Plugins.TLSShared
{
    public enum TLS13CipherSuite
    {
        TlsAes128GcmSha256,
        TlsAes256GcmSha384
    }

    public sealed class TLS13CipherSuiteParameters
    {
        public TLS13CipherSuite CipherSuite { get; internal set; }
        public int CodePoint { get; internal set; }
        public string Name { get; internal set; }
        public TLS13HashAlgorithm HashAlgorithm { get; internal set; }
        public string HashName { get; internal set; }
        public int HashLength { get; internal set; }
        public string AeadAlgorithm { get; internal set; }
        public int KeyLength { get; internal set; }
        public int IvLength { get; internal set; }
    }

    public static class TLS13CipherSuiteInfo
    {
        public static TLS13CipherSuiteParameters GetParameters(
            TLS13CipherSuite cipherSuite)
        {
            switch (cipherSuite)
            {
                case TLS13CipherSuite.TlsAes128GcmSha256:
                    return Create(
                        cipherSuite,
                        TLS13Constants.CipherSuiteTlsAes128GcmSha256,
                        "TLS_AES_128_GCM_SHA256",
                        TLS13HashAlgorithm.Sha256,
                        "SHA-256",
                        16);

                case TLS13CipherSuite.TlsAes256GcmSha384:
                    return Create(
                        cipherSuite,
                        TLS13Constants.CipherSuiteTlsAes256GcmSha384,
                        "TLS_AES_256_GCM_SHA384",
                        TLS13HashAlgorithm.Sha384,
                        "SHA-384",
                        32);

                default:
                    throw new ArgumentOutOfRangeException("cipherSuite");
            }
        }

        public static TLS13CipherSuite FromCodePoint(int codePoint)
        {
            switch (codePoint)
            {
                case TLS13Constants.CipherSuiteTlsAes128GcmSha256:
                    return TLS13CipherSuite.TlsAes128GcmSha256;

                case TLS13Constants.CipherSuiteTlsAes256GcmSha384:
                    return TLS13CipherSuite.TlsAes256GcmSha384;

                default:
                    throw new ArgumentException(
                        "Unsupported TLS 1.3 cipher suite: 0x" +
                        codePoint.ToString("X4") + ".",
                        "codePoint");
            }
        }

        public static TLS13CipherSuite ResolveNegotiated(
            byte[] clientHelloBytes,
            byte[] serverHelloBytes)
        {
            int selectedCodePoint = ParseServerHelloCipherSuite(serverHelloBytes);
            TLS13CipherSuite selected = FromCodePoint(selectedCodePoint);
            if (!ClientHelloOffersCipherSuite(clientHelloBytes, selectedCodePoint))
            {
                throw new ArgumentException(
                    "ServerHello selected " +
                    GetParameters(selected).Name +
                    " but ClientHello did not offer it.");
            }

            return selected;
        }

        public static TLS13CipherSuite ResolveNegotiatedFromTranscript(
            byte[] transcriptBytes)
        {
            byte[] safeTranscript = TLSBinary.CopyOrEmpty(transcriptBytes);
            if (safeTranscript.Length < TLSHandshakeEncoding.HeaderLength)
            {
                throw new ArgumentException("Handshake transcript is missing.");
            }

            int firstLength = ReadMessageLength(safeTranscript, 0, "ClientHello");
            int secondOffset = firstLength;
            int secondLength = ReadMessageLength(
                safeTranscript,
                secondOffset,
                "ServerHello");

            byte[] clientHello = Slice(safeTranscript, 0, firstLength);
            byte[] serverHello = Slice(safeTranscript, secondOffset, secondLength);
            return ResolveNegotiated(clientHello, serverHello);
        }

        public static bool ClientHelloOffersCipherSuite(
            byte[] clientHelloBytes,
            int cipherSuiteCodePoint)
        {
            byte[] body = ParseHandshake(
                clientHelloBytes,
                TLS13Constants.HandshakeTypeClientHello,
                "ClientHelloBytes");
            int offset = 2 + 32;
            Require(body, offset, 1, "ClientHello legacy_session_id length");
            int sessionIdLength = body[offset++];
            Require(body, offset, sessionIdLength, "ClientHello legacy_session_id");
            offset += sessionIdLength;
            Require(body, offset, 2, "ClientHello cipher_suites length");
            int suitesLength = TLSBinary.ReadUInt16(body, offset);
            offset += 2;
            if (suitesLength < 2 || (suitesLength & 1) != 0)
            {
                throw new ArgumentException("ClientHello cipher_suites vector is invalid.");
            }

            Require(body, offset, suitesLength, "ClientHello cipher_suites");
            int end = offset + suitesLength;
            while (offset < end)
            {
                if (TLSBinary.ReadUInt16(body, offset) == cipherSuiteCodePoint)
                {
                    return true;
                }

                offset += 2;
            }

            return false;
        }

        public static int ParseServerHelloCipherSuite(byte[] serverHelloBytes)
        {
            byte[] body = ParseHandshake(
                serverHelloBytes,
                TLS13Constants.HandshakeTypeServerHello,
                "ServerHelloBytes");
            int offset = 2 + 32;
            Require(body, offset, 1, "ServerHello legacy_session_id_echo length");
            int sessionIdLength = body[offset++];
            Require(body, offset, sessionIdLength + 2, "ServerHello selected cipher suite");
            offset += sessionIdLength;
            return TLSBinary.ReadUInt16(body, offset);
        }

        private static TLS13CipherSuiteParameters Create(
            TLS13CipherSuite cipherSuite,
            int codePoint,
            string name,
            TLS13HashAlgorithm hashAlgorithm,
            string hashName,
            int keyLength)
        {
            return new TLS13CipherSuiteParameters
            {
                CipherSuite = cipherSuite,
                CodePoint = codePoint,
                Name = name,
                HashAlgorithm = hashAlgorithm,
                HashName = hashName,
                HashLength = TLS13Crypto.GetHashLength(hashAlgorithm),
                AeadAlgorithm = "AES-GCM",
                KeyLength = keyLength,
                IvLength = 12
            };
        }

        private static byte[] ParseHandshake(
            byte[] message,
            byte expectedType,
            string inputName)
        {
            byte actualType;
            byte[] body;
            if (!TLSHandshakeEncoding.TryParseHandshakeMessage(
                    message,
                    out actualType,
                    out body))
            {
                throw new ArgumentException(
                    inputName + " is not a complete TLS Handshake message.");
            }

            if (actualType != expectedType)
            {
                throw new ArgumentException(
                    inputName + " has the wrong Handshake type.");
            }

            return body;
        }

        private static int ReadMessageLength(
            byte[] transcript,
            int offset,
            string messageName)
        {
            Require(
                transcript,
                offset,
                TLSHandshakeEncoding.HeaderLength,
                messageName + " header");
            int bodyLength = TLSBinary.ReadUInt24(transcript, offset + 1);
            int messageLength = TLSHandshakeEncoding.HeaderLength + bodyLength;
            Require(transcript, offset, messageLength, messageName);
            return messageLength;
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

        private static byte[] Slice(byte[] data, int offset, int length)
        {
            byte[] result = new byte[length];
            Buffer.BlockCopy(data, offset, result, 0, length);
            return result;
        }
    }
}
