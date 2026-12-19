/*
   Copyright CrypTool 2 Team <ct2contact@cryptool.org>

   Licensed under the Apache License, Version 2.0 (the "License");
   You may not use this file except in compliance with the License.
   You may obtain a copy of the License at

       http://www.apache.org/licenses/LICENSE-2.0

   Unless required by applicable law or agreed to in writing, software
   distributed under the License is distributed on an "AS IS" BASIS,
   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
   See the License for the specific language governing permissions and
   limitations under the License.
*/
using CrypTool.Plugins.TLSShared;
using System;
using System.Text;

namespace CrypTool.Plugins.TLS13ServerFinished
{
    public sealed class TLS13ServerFinishedResult
    {
        public byte[] ServerFinishedBytes { get; set; }
        public byte[] ServerFinishedVerifyData { get; set; }
        public byte[] ServerFinishedKey { get; set; }
        public byte[] TranscriptHashAfterServerFinished { get; set; }
        public byte[] HandshakeTranscriptThroughServerFinished { get; set; }
        public bool TranscriptConsistencyVerified { get; set; }
        public bool ServerFinishedVerified { get; set; }
        public string ServerFinishedSummary { get; set; }
        public TLS13CipherSuite CipherSuite { get; set; }
    }

    public static class TLS13ServerFinishedBuilder
    {
        public static TLS13ServerFinishedResult Build(
            byte[] serverHandshakeTrafficSecret,
            byte[] clientHelloBytes,
            byte[] serverHelloBytes,
            byte[] serverAuthenticationBytes,
            byte[] transcriptHashAfterCertificateVerify)
        {
            TLS13CipherSuite cipherSuite =
                TLS13CipherSuiteInfo.ResolveNegotiated(
                    clientHelloBytes,
                    serverHelloBytes);
            TLS13CipherSuiteParameters suite =
                TLS13CipherSuiteInfo.GetParameters(cipherSuite);
            byte[] safeServerHandshakeTrafficSecret =
                RequireLength(
                    serverHandshakeTrafficSecret,
                    suite.HashLength,
                    "ServerHandshakeTrafficSecret");
            byte[] safeTranscriptHashAfterCertificateVerify =
                RequireLength(
                    transcriptHashAfterCertificateVerify,
                    suite.HashLength,
                    "TranscriptHashAfterCertificateVerify");

            ValidateSingleHandshakeMessage(
                clientHelloBytes,
                TLS13Constants.HandshakeTypeClientHello,
                "ClientHelloBytes");
            ValidateSingleHandshakeMessage(
                serverHelloBytes,
                TLS13Constants.HandshakeTypeServerHello,
                "ServerHelloBytes");

            ParsedServerAuthentication parsedAuthentication =
                ParseServerAuthenticationBytes(serverAuthenticationBytes);

            TLS13Transcript transcriptThroughCertificateVerify =
                new TLS13Transcript(suite.HashAlgorithm);
            transcriptThroughCertificateVerify.AppendHandshakeMessage(
                clientHelloBytes);
            transcriptThroughCertificateVerify.AppendHandshakeMessage(
                serverHelloBytes);
            transcriptThroughCertificateVerify.AppendHandshakeMessage(
                parsedAuthentication.EncryptedExtensionsBytes);
            transcriptThroughCertificateVerify.AppendHandshakeMessage(
                parsedAuthentication.CertificateBytes);
            transcriptThroughCertificateVerify.AppendHandshakeMessage(
                parsedAuthentication.CertificateVerifyBytes);

            byte[] reconstructedHashAfterCertificateVerify =
                transcriptThroughCertificateVerify.ComputeHash();
            if (!ByteArrayEquals(
                    reconstructedHashAfterCertificateVerify,
                    safeTranscriptHashAfterCertificateVerify))
            {
                throw new ArgumentException(
                    "TranscriptHashAfterCertificateVerify does not match the reconstructed ClientHello || ServerHello || EncryptedExtensions || Certificate || CertificateVerify transcript.");
            }

            byte[] finishedKey = TLS13Hkdf.ComputeFinishedKey(
                safeServerHandshakeTrafficSecret,
                suite.HashAlgorithm);
            if (finishedKey.Length != suite.HashLength)
            {
                throw new InvalidOperationException(
                    "Server Finished key derivation produced an unexpected length.");
            }

            byte[] verifyData = TLS13Hkdf.ComputeFinishedVerifyData(
                safeServerHandshakeTrafficSecret,
                reconstructedHashAfterCertificateVerify,
                suite.HashAlgorithm);
            if (verifyData.Length != suite.HashLength)
            {
                throw new InvalidOperationException(
                    "Server Finished verify_data calculation produced an unexpected length.");
            }

            byte[] independentVerifyData = TLS13Crypto.Hmac(
                finishedKey,
                reconstructedHashAfterCertificateVerify,
                suite.HashAlgorithm);
            if (!ByteArrayEquals(verifyData, independentVerifyData))
            {
                throw new InvalidOperationException(
                    "Server Finished verify_data self-check failed.");
            }

            byte[] serverFinishedBytes =
                TLSHandshakeEncoding.BuildHandshakeMessage(
                    TLS13Constants.HandshakeTypeFinished,
                    verifyData);

            TLS13Transcript transcriptThroughServerFinished =
                new TLS13Transcript(suite.HashAlgorithm);
            transcriptThroughServerFinished.AppendHandshakeMessage(
                clientHelloBytes);
            transcriptThroughServerFinished.AppendHandshakeMessage(
                serverHelloBytes);
            transcriptThroughServerFinished.AppendHandshakeMessage(
                parsedAuthentication.EncryptedExtensionsBytes);
            transcriptThroughServerFinished.AppendHandshakeMessage(
                parsedAuthentication.CertificateBytes);
            transcriptThroughServerFinished.AppendHandshakeMessage(
                parsedAuthentication.CertificateVerifyBytes);
            transcriptThroughServerFinished.AppendHandshakeMessage(
                serverFinishedBytes);

            byte[] transcriptHashAfterServerFinished =
                transcriptThroughServerFinished.ComputeHash();
            byte[] transcriptBytes =
                transcriptThroughServerFinished.GetBytes();

            return new TLS13ServerFinishedResult
            {
                ServerFinishedBytes = serverFinishedBytes,
                ServerFinishedVerifyData = verifyData,
                ServerFinishedKey = finishedKey,
                TranscriptHashAfterServerFinished =
                    transcriptHashAfterServerFinished,
                HandshakeTranscriptThroughServerFinished = transcriptBytes,
                TranscriptConsistencyVerified = true,
                ServerFinishedVerified = true,
                CipherSuite = cipherSuite,
                ServerFinishedSummary = BuildSummary(
                    suite,
                    serverFinishedBytes.Length,
                    finishedKey.Length,
                    verifyData.Length,
                    reconstructedHashAfterCertificateVerify.Length,
                    transcriptHashAfterServerFinished)
            };
        }

        internal static ParsedServerAuthentication ParseServerAuthenticationBytes(
            byte[] serverAuthenticationBytes)
        {
            byte[] safeBytes = TLSBinary.CopyOrEmpty(serverAuthenticationBytes);
            if (safeBytes.Length == 0)
            {
                throw new ArgumentException(
                    "ServerAuthenticationBytes is missing.");
            }

            int offset = 0;
            byte[] encryptedExtensions = ReadNextHandshakeMessage(
                safeBytes,
                ref offset,
                TLS13Constants.HandshakeTypeEncryptedExtensions,
                "EncryptedExtensions");
            byte[] certificate = ReadNextHandshakeMessage(
                safeBytes,
                ref offset,
                TLS13Constants.HandshakeTypeCertificate,
                "Certificate");
            byte[] certificateVerify = ReadNextHandshakeMessage(
                safeBytes,
                ref offset,
                TLS13Constants.HandshakeTypeCertificateVerify,
                "CertificateVerify");

            if (offset != safeBytes.Length)
            {
                throw new ArgumentException(
                    "ServerAuthenticationBytes contains trailing bytes or extra Handshake messages.");
            }

            return new ParsedServerAuthentication
            {
                EncryptedExtensionsBytes = encryptedExtensions,
                CertificateBytes = certificate,
                CertificateVerifyBytes = certificateVerify
            };
        }

        private static byte[] ReadNextHandshakeMessage(
            byte[] data,
            ref int offset,
            byte expectedType,
            string messageName)
        {
            if (offset > data.Length - TLSHandshakeEncoding.HeaderLength)
            {
                throw new ArgumentException(
                    "ServerAuthenticationBytes is missing " + messageName + ".");
            }

            int bodyLength = TLSBinary.ReadUInt24(data, offset + 1);
            int messageLength = TLSHandshakeEncoding.HeaderLength + bodyLength;
            if (messageLength < TLSHandshakeEncoding.HeaderLength ||
                offset > data.Length - messageLength)
            {
                throw new ArgumentException(
                    "ServerAuthenticationBytes contains a truncated " +
                    messageName +
                    " Handshake message.");
            }

            byte[] message = Slice(data, offset, messageLength);
            byte actualType;
            byte[] ignoredBody;
            if (!TLSHandshakeEncoding.TryParseHandshakeMessage(
                    message,
                    out actualType,
                    out ignoredBody))
            {
                throw new ArgumentException(
                    messageName +
                    " is not a complete TLS Handshake message.");
            }

            if (actualType != expectedType)
            {
                throw new ArgumentException(
                    "ServerAuthenticationBytes expected " +
                    messageName +
                    " at this position.");
            }

            offset += messageLength;
            return message;
        }

        private static void ValidateSingleHandshakeMessage(
            byte[] message,
            byte expectedType,
            string inputName)
        {
            byte actualType;
            byte[] ignoredBody;
            if (!TLSHandshakeEncoding.TryParseHandshakeMessage(
                    message,
                    out actualType,
                    out ignoredBody))
            {
                throw new ArgumentException(
                    inputName +
                    " is not exactly one complete TLS Handshake message.");
            }

            if (actualType != expectedType)
            {
                throw new ArgumentException(
                    inputName + " has an unexpected TLS Handshake type.");
            }
        }

        private static byte[] RequireLength(
            byte[] value,
            int expectedLength,
            string inputName)
        {
            byte[] safeValue = TLSBinary.CopyOrEmpty(value);
            if (safeValue.Length != expectedLength)
            {
                throw new ArgumentException(
                    inputName +
                    " must be exactly " +
                    expectedLength +
                    " bytes for the negotiated TLS 1.3 cipher suite.");
            }

            return safeValue;
        }

        private static string BuildSummary(
            TLS13CipherSuiteParameters suite,
            int finishedHandshakeLength,
            int finishedKeyLength,
            int verifyDataLength,
            int transcriptHashBeforeFinishedLength,
            byte[] transcriptHashAfterServerFinished)
        {
            StringBuilder builder = new StringBuilder();
            builder.AppendLine("TLS 1.3 Server Finished");
            builder.AppendLine();
            builder.AppendLine("Protocol semantic version: TLS 1.3");
            builder.AppendLine("Cipher suite profile: " + suite.Name);
            builder.AppendLine("Hash: " + suite.HashName);
            builder.AppendLine("Base secret: server_handshake_traffic_secret_0");
            builder.AppendLine("Finished label: \"finished\"");
            builder.AppendLine("Finished key length: " + finishedKeyLength + " bytes");
            builder.AppendLine("Transcript checkpoint for verify_data: through server CertificateVerify");
            builder.AppendLine("Transcript hash before Finished length: " + transcriptHashBeforeFinishedLength + " bytes");
            builder.AppendLine("verify_data length: " + verifyDataLength + " bytes");
            builder.AppendLine("Finished Handshake length: " + finishedHandshakeLength + " bytes");
            builder.AppendLine("Transcript consistency verified: true");
            builder.AppendLine("Finished self-verification: true");
            builder.AppendLine("TranscriptHashAfterServerFinished Base64: " +
                Convert.ToBase64String(
                    TLSBinary.CopyOrEmpty(transcriptHashAfterServerFinished)));
            builder.AppendLine();
            builder.AppendLine("Master Secret and application traffic secrets are intentionally deferred to TLS13ApplicationKeySchedule.");
            builder.AppendLine("Client Finished is intentionally deferred to a later component.");
            builder.AppendLine("Record protection and Alert messages are intentionally outside this component.");

            return builder.ToString().TrimEnd();
        }

        private static byte[] Slice(byte[] data, int offset, int length)
        {
            byte[] result = new byte[length];
            Buffer.BlockCopy(data, offset, result, 0, length);
            return result;
        }

        private static bool ByteArrayEquals(byte[] left, byte[] right)
        {
            if (left == null || right == null || left.Length != right.Length)
            {
                return false;
            }

            int difference = 0;
            for (int i = 0; i < left.Length; i++)
            {
                difference |= left[i] ^ right[i];
            }

            return difference == 0;
        }
    }

    public sealed class ParsedServerAuthentication
    {
        public byte[] EncryptedExtensionsBytes { get; set; }
        public byte[] CertificateBytes { get; set; }
        public byte[] CertificateVerifyBytes { get; set; }
    }
}
