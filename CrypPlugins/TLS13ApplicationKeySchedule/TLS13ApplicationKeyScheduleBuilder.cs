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

namespace CrypTool.Plugins.TLS13ApplicationKeySchedule
{
    public sealed class TLS13ApplicationKeyScheduleResult
    {
        public byte[] SecondDerivedSecret { get; set; }
        public byte[] MasterSecret { get; set; }
        public byte[] ClientApplicationTrafficSecret { get; set; }
        public byte[] ServerApplicationTrafficSecret { get; set; }
        public byte[] ExporterMasterSecret { get; set; }
        public byte[] ClientApplicationKey { get; set; }
        public byte[] ClientApplicationIV { get; set; }
        public byte[] ServerApplicationKey { get; set; }
        public byte[] ServerApplicationIV { get; set; }
        public bool TranscriptConsistencyVerified { get; set; }
        public bool ApplicationKeyScheduleVerified { get; set; }
        public string ApplicationKeyScheduleSummary { get; set; }
        public TLS13CipherSuite CipherSuite { get; set; }
    }

    public static class TLS13ApplicationKeyScheduleBuilder
    {
        public static TLS13ApplicationKeyScheduleResult Build(
            byte[] handshakeSecret,
            byte[] handshakeTranscriptThroughServerFinished,
            byte[] transcriptHashAfterServerFinished)
        {
            TLS13CipherSuite cipherSuite =
                TLS13CipherSuiteInfo.ResolveNegotiatedFromTranscript(
                    handshakeTranscriptThroughServerFinished);
            TLS13CipherSuiteParameters suite =
                TLS13CipherSuiteInfo.GetParameters(cipherSuite);
            byte[] safeHandshakeSecret =
                RequireLength(handshakeSecret, suite.HashLength, "HandshakeSecret");
            byte[] safeTranscriptHash =
                RequireLength(
                    transcriptHashAfterServerFinished,
                    suite.HashLength,
                    "TranscriptHashAfterServerFinished");
            byte[] safeTranscriptBytes =
                ValidateTranscriptThroughServerFinished(
                    handshakeTranscriptThroughServerFinished);

            byte[] reconstructedTranscriptHash =
                TLS13Crypto.Hash(
                    safeTranscriptBytes,
                    suite.HashAlgorithm);
            if (!ByteArrayEquals(reconstructedTranscriptHash, safeTranscriptHash))
            {
                throw new ArgumentException(
                    "TranscriptHashAfterServerFinished does not match HandshakeTranscriptThroughServerFinished.");
            }

            byte[] emptyHash = TLS13Crypto.Hash(
                new byte[0],
                suite.HashAlgorithm);
            byte[] secondDerivedSecret = TLS13Hkdf.DeriveSecret(
                safeHandshakeSecret,
                "derived",
                emptyHash,
                suite.HashAlgorithm);
            RequireDerivedLength(
                secondDerivedSecret,
                suite.HashLength,
                "SecondDerivedSecret");

            byte[] masterSecret = TLS13Hkdf.Extract(
                secondDerivedSecret,
                new byte[suite.HashLength],
                suite.HashAlgorithm);
            RequireDerivedLength(masterSecret, suite.HashLength, "MasterSecret");

            byte[] clientApplicationTrafficSecret = TLS13Hkdf.DeriveSecret(
                masterSecret,
                "c ap traffic",
                reconstructedTranscriptHash,
                suite.HashAlgorithm);
            RequireDerivedLength(
                clientApplicationTrafficSecret,
                suite.HashLength,
                "ClientApplicationTrafficSecret");

            byte[] serverApplicationTrafficSecret = TLS13Hkdf.DeriveSecret(
                masterSecret,
                "s ap traffic",
                reconstructedTranscriptHash,
                suite.HashAlgorithm);
            RequireDerivedLength(
                serverApplicationTrafficSecret,
                suite.HashLength,
                "ServerApplicationTrafficSecret");

            byte[] exporterMasterSecret = TLS13Hkdf.DeriveSecret(
                masterSecret,
                "exp master",
                reconstructedTranscriptHash,
                suite.HashAlgorithm);
            RequireDerivedLength(
                exporterMasterSecret,
                suite.HashLength,
                "ExporterMasterSecret");

            VerifyDeriveSecretFromMessages(
                masterSecret,
                "c ap traffic",
                safeTranscriptBytes,
                clientApplicationTrafficSecret,
                "ClientApplicationTrafficSecret",
                suite.HashAlgorithm);
            VerifyDeriveSecretFromMessages(
                masterSecret,
                "s ap traffic",
                safeTranscriptBytes,
                serverApplicationTrafficSecret,
                "ServerApplicationTrafficSecret",
                suite.HashAlgorithm);
            VerifyDeriveSecretFromMessages(
                masterSecret,
                "exp master",
                safeTranscriptBytes,
                exporterMasterSecret,
                "ExporterMasterSecret",
                suite.HashAlgorithm);

            if (ByteArrayEquals(
                    clientApplicationTrafficSecret,
                    serverApplicationTrafficSecret))
            {
                throw new InvalidOperationException(
                    "Client and server application traffic secrets must differ.");
            }

            byte[] clientApplicationKey = TLS13Hkdf.ExpandLabel(
                clientApplicationTrafficSecret,
                "key",
                new byte[0],
                suite.KeyLength,
                suite.HashAlgorithm);
            RequireDerivedLength(
                clientApplicationKey,
                suite.KeyLength,
                "ClientApplicationKey");

            byte[] clientApplicationIV = TLS13Hkdf.ExpandLabel(
                clientApplicationTrafficSecret,
                "iv",
                new byte[0],
                suite.IvLength,
                suite.HashAlgorithm);
            RequireDerivedLength(
                clientApplicationIV,
                suite.IvLength,
                "ClientApplicationIV");

            byte[] serverApplicationKey = TLS13Hkdf.ExpandLabel(
                serverApplicationTrafficSecret,
                "key",
                new byte[0],
                suite.KeyLength,
                suite.HashAlgorithm);
            RequireDerivedLength(
                serverApplicationKey,
                suite.KeyLength,
                "ServerApplicationKey");

            byte[] serverApplicationIV = TLS13Hkdf.ExpandLabel(
                serverApplicationTrafficSecret,
                "iv",
                new byte[0],
                suite.IvLength,
                suite.HashAlgorithm);
            RequireDerivedLength(
                serverApplicationIV,
                suite.IvLength,
                "ServerApplicationIV");

            if (ByteArrayEquals(clientApplicationKey, serverApplicationKey))
            {
                throw new InvalidOperationException(
                    "Client and server application write keys must differ.");
            }

            return new TLS13ApplicationKeyScheduleResult
            {
                SecondDerivedSecret = secondDerivedSecret,
                MasterSecret = masterSecret,
                ClientApplicationTrafficSecret =
                    clientApplicationTrafficSecret,
                ServerApplicationTrafficSecret =
                    serverApplicationTrafficSecret,
                ExporterMasterSecret = exporterMasterSecret,
                ClientApplicationKey = clientApplicationKey,
                ClientApplicationIV = clientApplicationIV,
                ServerApplicationKey = serverApplicationKey,
                ServerApplicationIV = serverApplicationIV,
                TranscriptConsistencyVerified = true,
                ApplicationKeyScheduleVerified = true,
                CipherSuite = cipherSuite,
                ApplicationKeyScheduleSummary = BuildSummary(
                    suite,
                    secondDerivedSecret.Length,
                    masterSecret.Length,
                    clientApplicationTrafficSecret.Length,
                    serverApplicationTrafficSecret.Length,
                    exporterMasterSecret.Length,
                    clientApplicationKey.Length,
                    clientApplicationIV.Length,
                    serverApplicationKey.Length,
                    serverApplicationIV.Length)
            };
        }

        internal static byte[] ValidateTranscriptThroughServerFinished(
            byte[] transcriptBytes)
        {
            byte[] safeTranscript = TLSBinary.CopyOrEmpty(transcriptBytes);
            if (safeTranscript.Length == 0)
            {
                throw new ArgumentException(
                    "HandshakeTranscriptThroughServerFinished is missing.");
            }

            int offset = 0;
            byte lastType = 0;
            byte[] lastBody = new byte[0];
            int messageCount = 0;
            while (offset < safeTranscript.Length)
            {
                if (offset > safeTranscript.Length - TLSHandshakeEncoding.HeaderLength)
                {
                    throw new ArgumentException(
                        "HandshakeTranscriptThroughServerFinished contains trailing bytes.");
                }

                int bodyLength = TLSBinary.ReadUInt24(safeTranscript, offset + 1);
                int messageLength = TLSHandshakeEncoding.HeaderLength + bodyLength;
                if (messageLength < TLSHandshakeEncoding.HeaderLength ||
                    offset > safeTranscript.Length - messageLength)
                {
                    throw new ArgumentException(
                        "HandshakeTranscriptThroughServerFinished contains a truncated Handshake message.");
                }

                byte[] message = Slice(safeTranscript, offset, messageLength);
                if (!TLSHandshakeEncoding.TryParseHandshakeMessage(
                        message,
                        out lastType,
                        out lastBody))
                {
                    throw new ArgumentException(
                        "HandshakeTranscriptThroughServerFinished contains malformed Handshake framing.");
                }

                offset += messageLength;
                messageCount++;
            }

            if (messageCount == 0 ||
                lastType != TLS13Constants.HandshakeTypeFinished ||
                lastBody.Length != TLS13CipherSuiteInfo.GetParameters(
                    TLS13CipherSuiteInfo.ResolveNegotiatedFromTranscript(
                        safeTranscript)).HashLength)
            {
                throw new ArgumentException(
                    "HandshakeTranscriptThroughServerFinished must end with one Finished Handshake message whose length matches the negotiated cipher suite hash.");
            }

            return safeTranscript;
        }

        private static void VerifyDeriveSecretFromMessages(
            byte[] masterSecret,
            string label,
            byte[] transcriptBytes,
            byte[] expected,
            string outputName,
            TLS13HashAlgorithm hashAlgorithm)
        {
            byte[] fromMessages = TLS13Hkdf.DeriveSecretFromMessages(
                masterSecret,
                label,
                transcriptBytes,
                hashAlgorithm);
            if (!ByteArrayEquals(fromMessages, expected))
            {
                throw new InvalidOperationException(
                    outputName + " internal transcript self-check failed.");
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

        private static void RequireDerivedLength(
            byte[] value,
            int expectedLength,
            string outputName)
        {
            if (value == null || value.Length != expectedLength)
            {
                throw new InvalidOperationException(
                    outputName +
                    " derivation did not produce " +
                    expectedLength +
                    " bytes.");
            }
        }

        private static string BuildSummary(
            TLS13CipherSuiteParameters suite,
            int secondDerivedSecretLength,
            int masterSecretLength,
            int clientApplicationTrafficSecretLength,
            int serverApplicationTrafficSecretLength,
            int exporterMasterSecretLength,
            int clientApplicationKeyLength,
            int clientApplicationIVLength,
            int serverApplicationKeyLength,
            int serverApplicationIVLength)
        {
            StringBuilder builder = new StringBuilder();
            builder.AppendLine("TLS 1.3 Application Key Schedule");
            builder.AppendLine();
            builder.AppendLine("Protocol semantic version: TLS 1.3");
            builder.AppendLine("Cipher suite profile: " + suite.Name);
            builder.AppendLine("Hash: " + suite.HashName);
            builder.AppendLine("Second derived transition: Handshake Secret -> Master Secret");
            builder.AppendLine("Second Derived Secret length: " + secondDerivedSecretLength + " bytes");
            builder.AppendLine("Master Secret length: " + masterSecretLength + " bytes");
            builder.AppendLine("Transcript checkpoint: through Server Finished");
            builder.AppendLine("client_application_traffic_secret_0 length: " + clientApplicationTrafficSecretLength + " bytes");
            builder.AppendLine("server_application_traffic_secret_0 length: " + serverApplicationTrafficSecretLength + " bytes");
            builder.AppendLine("exporter_master_secret length: " + exporterMasterSecretLength + " bytes");
            builder.AppendLine("client application key length: " + clientApplicationKeyLength + " bytes");
            builder.AppendLine("client application IV length: " + clientApplicationIVLength + " bytes");
            builder.AppendLine("server application key length: " + serverApplicationKeyLength + " bytes");
            builder.AppendLine("server application IV length: " + serverApplicationIVLength + " bytes");
            builder.AppendLine("Transcript consistency verified: true");
            builder.AppendLine("Application key schedule verification: true");
            builder.AppendLine();
            builder.AppendLine("Master Secret itself does not mathematically depend on Server Finished; application traffic secrets and exporter_master_secret use the Server Finished transcript checkpoint.");
            builder.AppendLine("Application keys and IVs are provisional future Record integration outputs.");
            builder.AppendLine("Resumption master secret and Client Finished are intentionally not generated in this component.");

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
}
