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

namespace CrypTool.Plugins.TLS13ClientFinished
{
    public sealed class TLS13ClientFinishedResult
    {
        public byte[] ClientFinishedBytes { get; set; }
        public byte[] ClientFinishedVerifyData { get; set; }
        public byte[] ClientFinishedKey { get; set; }
        public byte[] TranscriptHashAfterClientFinished { get; set; }
        public byte[] HandshakeTranscriptThroughClientFinished { get; set; }
        public bool TranscriptConsistencyVerified { get; set; }
        public bool ClientFinishedVerified { get; set; }
        public string ClientFinishedSummary { get; set; }
        public TLS13CipherSuite CipherSuite { get; set; }
    }

    public static class TLS13ClientFinishedBuilder
    {
        public static TLS13ClientFinishedResult Build(
            byte[] clientHandshakeTrafficSecret,
            byte[] handshakeTranscriptThroughServerFinished,
            byte[] transcriptHashAfterServerFinished)
        {
            TLS13CipherSuite cipherSuite =
                TLS13CipherSuiteInfo.ResolveNegotiatedFromTranscript(
                    handshakeTranscriptThroughServerFinished);
            TLS13CipherSuiteParameters suite =
                TLS13CipherSuiteInfo.GetParameters(cipherSuite);
            byte[] safeClientHandshakeTrafficSecret =
                RequireLength(
                    clientHandshakeTrafficSecret,
                    suite.HashLength,
                    "ClientHandshakeTrafficSecret");
            byte[] safeTranscriptHashAfterServerFinished =
                RequireLength(
                    transcriptHashAfterServerFinished,
                    suite.HashLength,
                    "TranscriptHashAfterServerFinished");
            byte[] safeTranscriptThroughServerFinished =
                ValidateTranscriptThroughServerFinished(
                    handshakeTranscriptThroughServerFinished);

            byte[] reconstructedHashAfterServerFinished =
                TLS13Crypto.Hash(
                    safeTranscriptThroughServerFinished,
                    suite.HashAlgorithm);
            if (!ByteArrayEquals(
                    reconstructedHashAfterServerFinished,
                    safeTranscriptHashAfterServerFinished))
            {
                throw new ArgumentException(
                    "TranscriptHashAfterServerFinished does not match HandshakeTranscriptThroughServerFinished.");
            }

            byte[] finishedKey = TLS13Hkdf.ComputeFinishedKey(
                safeClientHandshakeTrafficSecret,
                suite.HashAlgorithm);
            RequireDerivedLength(
                finishedKey,
                suite.HashLength,
                "ClientFinishedKey");

            byte[] verifyData = TLS13Hkdf.ComputeFinishedVerifyData(
                safeClientHandshakeTrafficSecret,
                reconstructedHashAfterServerFinished,
                suite.HashAlgorithm);
            RequireDerivedLength(
                verifyData,
                suite.HashLength,
                "ClientFinishedVerifyData");

            byte[] independentVerifyData = TLS13Crypto.Hmac(
                finishedKey,
                reconstructedHashAfterServerFinished,
                suite.HashAlgorithm);
            if (!ByteArrayEquals(verifyData, independentVerifyData))
            {
                throw new InvalidOperationException(
                    "Client Finished verify_data self-check failed.");
            }

            byte[] clientFinishedBytes =
                TLSHandshakeEncoding.BuildHandshakeMessage(
                    TLS13Constants.HandshakeTypeFinished,
                    verifyData);

            if (clientFinishedBytes.Length !=
                TLSHandshakeEncoding.HeaderLength + suite.HashLength)
            {
                throw new InvalidOperationException(
                    "Client Finished serialization produced an unexpected length.");
            }

            byte[] transcriptBytes = TLSBinary.Concat(
                safeTranscriptThroughServerFinished,
                clientFinishedBytes);

            TLS13Transcript transcriptThroughClientFinished =
                new TLS13Transcript(suite.HashAlgorithm);
            AppendTranscriptMessages(
                transcriptThroughClientFinished,
                transcriptBytes,
                "HandshakeTranscriptThroughClientFinished");
            byte[] transcriptHashAfterClientFinished =
                transcriptThroughClientFinished.ComputeHash();
            byte[] normalizedTranscriptBytes =
                transcriptThroughClientFinished.GetBytes();

            return new TLS13ClientFinishedResult
            {
                ClientFinishedBytes = clientFinishedBytes,
                ClientFinishedVerifyData = verifyData,
                ClientFinishedKey = finishedKey,
                TranscriptHashAfterClientFinished =
                    transcriptHashAfterClientFinished,
                HandshakeTranscriptThroughClientFinished =
                    normalizedTranscriptBytes,
                TranscriptConsistencyVerified = true,
                ClientFinishedVerified = true,
                CipherSuite = cipherSuite,
                ClientFinishedSummary = BuildSummary(
                    suite,
                    clientFinishedBytes.Length,
                    finishedKey.Length,
                    verifyData.Length,
                    reconstructedHashAfterServerFinished.Length,
                    transcriptHashAfterClientFinished)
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

            byte lastType;
            byte[] lastBody;
            ParseTranscript(
                safeTranscript,
                out lastType,
                out lastBody,
                "HandshakeTranscriptThroughServerFinished");

            if (lastType != TLS13Constants.HandshakeTypeFinished ||
                lastBody.Length != TLS13CipherSuiteInfo.GetParameters(
                    TLS13CipherSuiteInfo.ResolveNegotiatedFromTranscript(
                        safeTranscript)).HashLength)
            {
                throw new ArgumentException(
                    "HandshakeTranscriptThroughServerFinished must end with one Server Finished Handshake message whose length matches the negotiated cipher suite hash.");
            }

            return safeTranscript;
        }

        private static void AppendTranscriptMessages(
            TLS13Transcript transcript,
            byte[] transcriptBytes,
            string inputName)
        {
            int offset = 0;
            while (offset < transcriptBytes.Length)
            {
                int bodyLength = TLSBinary.ReadUInt24(transcriptBytes, offset + 1);
                int messageLength = TLSHandshakeEncoding.HeaderLength + bodyLength;
                transcript.AppendHandshakeMessage(
                    Slice(transcriptBytes, offset, messageLength));
                offset += messageLength;
            }
        }

        private static void ParseTranscript(
            byte[] transcriptBytes,
            out byte lastType,
            out byte[] lastBody,
            string inputName)
        {
            int offset = 0;
            int messageCount = 0;
            lastType = 0;
            lastBody = new byte[0];

            while (offset < transcriptBytes.Length)
            {
                if (offset > transcriptBytes.Length - TLSHandshakeEncoding.HeaderLength)
                {
                    throw new ArgumentException(
                        inputName + " contains trailing bytes.");
                }

                int bodyLength = TLSBinary.ReadUInt24(transcriptBytes, offset + 1);
                int messageLength = TLSHandshakeEncoding.HeaderLength + bodyLength;
                if (messageLength < TLSHandshakeEncoding.HeaderLength ||
                    offset > transcriptBytes.Length - messageLength)
                {
                    throw new ArgumentException(
                        inputName + " contains a truncated Handshake message.");
                }

                byte[] message = Slice(transcriptBytes, offset, messageLength);
                if (!TLSHandshakeEncoding.TryParseHandshakeMessage(
                        message,
                        out lastType,
                        out lastBody))
                {
                    throw new ArgumentException(
                        inputName + " contains malformed Handshake framing.");
                }

                offset += messageLength;
                messageCount++;
            }

            if (messageCount == 0)
            {
                throw new ArgumentException(inputName + " is empty.");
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
            int clientFinishedLength,
            int finishedKeyLength,
            int verifyDataLength,
            int transcriptHashBeforeLength,
            byte[] transcriptHashAfterClientFinished)
        {
            StringBuilder builder = new StringBuilder();
            builder.AppendLine("TLS 1.3 Client Finished");
            builder.AppendLine();
            builder.AppendLine("Protocol semantic version: TLS 1.3");
            builder.AppendLine("Cipher suite: " + suite.Name);
            builder.AppendLine("Hash: " + suite.HashName);
            builder.AppendLine("Base secret: client_handshake_traffic_secret_0");
            builder.AppendLine("Finished label: \"finished\"");
            builder.AppendLine("Finished key length: " + finishedKeyLength + " bytes");
            builder.AppendLine("Transcript checkpoint for verify_data: through Server Finished");
            builder.AppendLine("Transcript hash before Client Finished length: " + transcriptHashBeforeLength + " bytes");
            builder.AppendLine("verify_data length: " + verifyDataLength + " bytes");
            builder.AppendLine("Client Finished Handshake length: " + clientFinishedLength + " bytes");
            builder.AppendLine("Transcript consistency verified: true");
            builder.AppendLine("Client Finished self-check: true");
            builder.AppendLine("TranscriptHashAfterClientFinished Base64: " +
                Convert.ToBase64String(transcriptHashAfterClientFinished));
            builder.AppendLine();
            builder.AppendLine("Resumption master secret, Record protection, Alert messages, and application data are intentionally outside this component.");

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
