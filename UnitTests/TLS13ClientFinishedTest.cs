using CrypTool.Plugins.PKIShared;
using CrypTool.Plugins.TLS13ApplicationKeySchedule;
using CrypTool.Plugins.TLS13ClientFinished;
using CrypTool.Plugins.TLS13ClientHello;
using CrypTool.Plugins.TLS13KeySchedule;
using CrypTool.Plugins.TLS13ServerAuthentication;
using CrypTool.Plugins.TLS13ServerFinished;
using CrypTool.Plugins.TLS13ServerHello;
using CrypTool.Plugins.TLSShared;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using System;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;

namespace UnitTests
{
    [TestClass]
    public class TLS13ClientFinishedTest
    {
        [TestMethod]
        public void ClientFinishedBuildsVerifyDataAndCompletedTranscript()
        {
            RuntimeFlow flow = CreateRuntimeFlow();

            TLS13ClientFinishedResult result =
                TLS13ClientFinishedBuilder.Build(
                    flow.KeySchedule.ClientHandshakeTrafficSecret,
                    flow.ServerFinished.HandshakeTranscriptThroughServerFinished,
                    flow.ServerFinished.TranscriptHashAfterServerFinished);

            Assert.IsTrue(result.TranscriptConsistencyVerified);
            Assert.IsTrue(result.ClientFinishedVerified);
            Assert.AreEqual(32, result.ClientFinishedKey.Length);
            Assert.AreEqual(32, result.ClientFinishedVerifyData.Length);
            AssertFinishedMessage(
                result.ClientFinishedBytes,
                result.ClientFinishedVerifyData);

            byte[] expectedTranscript = TLSBinary.Concat(
                flow.ServerFinished.HandshakeTranscriptThroughServerFinished,
                result.ClientFinishedBytes);
            CollectionAssert.AreEqual(
                expectedTranscript,
                result.HandshakeTranscriptThroughClientFinished);
            CollectionAssert.AreEqual(
                TLS13Crypto.Hash(expectedTranscript, TLS13HashAlgorithm.Sha256),
                result.TranscriptHashAfterClientFinished);

            byte[] expectedVerifyData = TLS13Crypto.Hmac(
                result.ClientFinishedKey,
                flow.ServerFinished.TranscriptHashAfterServerFinished,
                TLS13HashAlgorithm.Sha256);
            CollectionAssert.AreEqual(
                expectedVerifyData,
                result.ClientFinishedVerifyData);
        }

        [TestMethod]
        public void PluginExecutesAndClearsStaleOutputsAfterFailure()
        {
            RuntimeFlow flow = CreateRuntimeFlow();
            TLS13ClientFinished plugin = new TLS13ClientFinished();
            plugin.ClientHandshakeTrafficSecret =
                flow.KeySchedule.ClientHandshakeTrafficSecret;
            plugin.HandshakeTranscriptThroughServerFinished =
                flow.ServerFinished.HandshakeTranscriptThroughServerFinished;
            plugin.TranscriptHashAfterServerFinished =
                flow.ServerFinished.TranscriptHashAfterServerFinished;

            plugin.Execute();

            Assert.IsTrue(plugin.TranscriptConsistencyVerified);
            Assert.IsTrue(plugin.ClientFinishedVerified);
            Assert.AreEqual(36, plugin.ClientFinishedBytes.Length);
            Assert.AreEqual(32, plugin.ClientFinishedVerifyData.Length);
            Assert.AreEqual(32, plugin.ClientFinishedKey.Length);
            Assert.AreEqual(32, plugin.TranscriptHashAfterClientFinished.Length);
            Assert.IsTrue(
                plugin.HandshakeTranscriptThroughClientFinished.Length >
                flow.ServerFinished.HandshakeTranscriptThroughServerFinished.Length);

            plugin.ClientHandshakeTrafficSecret = new byte[31];
            plugin.Execute();

            Assert.AreEqual(0, plugin.ClientFinishedBytes.Length);
            Assert.AreEqual(0, plugin.ClientFinishedVerifyData.Length);
            Assert.AreEqual(0, plugin.ClientFinishedKey.Length);
            Assert.AreEqual(0, plugin.TranscriptHashAfterClientFinished.Length);
            Assert.AreEqual(0, plugin.HandshakeTranscriptThroughClientFinished.Length);
            Assert.IsFalse(plugin.TranscriptConsistencyVerified);
            Assert.IsFalse(plugin.ClientFinishedVerified);
        }

        [TestMethod]
        public void InvalidInputsAreRejected()
        {
            RuntimeFlow flow = CreateRuntimeFlow();

            AssertRejected(delegate
            {
                TLS13ClientFinishedBuilder.Build(
                    new byte[31],
                    flow.ServerFinished.HandshakeTranscriptThroughServerFinished,
                    flow.ServerFinished.TranscriptHashAfterServerFinished);
            });

            AssertRejected(delegate
            {
                TLS13ClientFinishedBuilder.Build(
                    flow.KeySchedule.ClientHandshakeTrafficSecret,
                    new byte[0],
                    flow.ServerFinished.TranscriptHashAfterServerFinished);
            });

            AssertRejected(delegate
            {
                TLS13ClientFinishedBuilder.Build(
                    flow.KeySchedule.ClientHandshakeTrafficSecret,
                    flow.ServerFinished.HandshakeTranscriptThroughServerFinished,
                    new byte[31]);
            });

            byte[] wrongHash = Copy(
                flow.ServerFinished.TranscriptHashAfterServerFinished);
            wrongHash[0] ^= 0x01;
            AssertRejected(delegate
            {
                TLS13ClientFinishedBuilder.Build(
                    flow.KeySchedule.ClientHandshakeTrafficSecret,
                    flow.ServerFinished.HandshakeTranscriptThroughServerFinished,
                    wrongHash);
            });

            byte[] wrongFinalType = Copy(
                flow.ServerFinished.HandshakeTranscriptThroughServerFinished);
            wrongFinalType[wrongFinalType.Length - 36] =
                TLS13Constants.HandshakeTypeCertificate;
            AssertRejectedWithMatchingHash(flow, wrongFinalType);

            byte[] truncated = Copy(
                flow.ServerFinished.HandshakeTranscriptThroughServerFinished);
            Array.Resize(ref truncated, truncated.Length - 1);
            AssertRejectedWithMatchingHash(flow, truncated);
        }

        [TestMethod]
        public void ClientFinishedDoesNotExposeResumptionApplicationRecordOrAlertOutputs()
        {
            PropertyInfo[] properties =
                typeof(TLS13ClientFinished).GetProperties();

            for (int i = 0; i < properties.Length; i++)
            {
                string name = properties[i].Name;
                Assert.IsFalse(
                    name.IndexOf(
                        "ResumptionMasterSecret",
                        StringComparison.OrdinalIgnoreCase) >= 0);
                Assert.IsFalse(
                    name.IndexOf(
                        "ApplicationTrafficSecret",
                        StringComparison.OrdinalIgnoreCase) >= 0);
                Assert.IsFalse(
                    name.IndexOf(
                        "ExporterMasterSecret",
                        StringComparison.OrdinalIgnoreCase) >= 0);
                Assert.IsFalse(
                    name.IndexOf(
                        "ApplicationKey",
                        StringComparison.OrdinalIgnoreCase) >= 0);
                Assert.IsFalse(
                    name.IndexOf(
                        "Record",
                        StringComparison.OrdinalIgnoreCase) >= 0);
                Assert.IsFalse(
                    name.IndexOf(
                        "Alert",
                        StringComparison.OrdinalIgnoreCase) >= 0);
            }
        }

        [TestMethod]
        public void RuntimeFlowCanRunApplicationKeyScheduleAndClientFinishedInParallel()
        {
            RuntimeFlow flow = CreateRuntimeFlow();

            Assert.IsTrue(flow.ApplicationKeySchedule.ApplicationKeyScheduleVerified);

            TLS13ClientFinishedResult clientFinished =
                TLS13ClientFinishedBuilder.Build(
                    flow.KeySchedule.ClientHandshakeTrafficSecret,
                    flow.ServerFinished.HandshakeTranscriptThroughServerFinished,
                    flow.ServerFinished.TranscriptHashAfterServerFinished);

            Assert.IsTrue(clientFinished.ClientFinishedVerified);
            Assert.AreEqual(36, clientFinished.ClientFinishedBytes.Length);
            Assert.AreEqual(32, clientFinished.TranscriptHashAfterClientFinished.Length);
        }

        [TestMethod]
        public void Rfc8448Section3ClientFinishedMatchesPublishedValues()
        {
            byte[] clientHandshakeTrafficSecret = Hex(
                "b3 ed db 12 6e 06 7f 35 a7 80 b3 ab f4 5e 2d 8f" +
                "3b 1a 95 07 38 f5 2e 96 00 74 6a 0e 27 a5 5a 21");
            byte[] transcriptThroughServerFinished = TLSBinary.Concat(
                Rfc8448Section3ClientHello(),
                Rfc8448Section3ServerHello(),
                Rfc8448Section3ServerAuthentication(),
                Rfc8448Section3ServerFinished());
            byte[] transcriptHashAfterServerFinished = Hex(
                "96 08 10 2a 0f 1c cc 6d b6 25 0b 7b 7e 41 7b 1a" +
                "00 0e aa da 3d aa e4 77 7a 76 86 c9 ff 83 df 13");

            CollectionAssert.AreEqual(
                transcriptHashAfterServerFinished,
                TLS13Crypto.Hash(
                    transcriptThroughServerFinished,
                    TLS13HashAlgorithm.Sha256));

            TLS13ClientFinishedResult result =
                TLS13ClientFinishedBuilder.Build(
                    clientHandshakeTrafficSecret,
                    transcriptThroughServerFinished,
                    transcriptHashAfterServerFinished);

            CollectionAssert.AreEqual(
                Hex(
                    "b8 0a d0 10 15 fb 2f 0b d6 5f f7 d4 da 5d 6b f8" +
                    "3f 84 82 1d 1f 87 fd c7 d3 c7 5b 5a 7b 42 d9 c4"),
                result.ClientFinishedKey);
            CollectionAssert.AreEqual(
                Hex(
                    "a8 ec 43 6d 67 76 34 ae 52 5a c1 fc eb e1 1a 03" +
                    "9e c1 76 94 fa c6 e9 85 27 b6 42 f2 ed d5 ce 61"),
                result.ClientFinishedVerifyData);
            CollectionAssert.AreEqual(
                Hex(
                    "14 00 00 20 a8 ec 43 6d 67 76 34 ae 52 5a c1 fc" +
                    "eb e1 1a 03 9e c1 76 94 fa c6 e9 85 27 b6 42 f2" +
                    "ed d5 ce 61"),
                result.ClientFinishedBytes);
            CollectionAssert.AreEqual(
                Hex(
                    "20 91 45 a9 6e e8 e2 a1 22 ff 81 00 47 cc 95 26" +
                    "84 65 8d 60 49 e8 64 29 42 6d b8 7c 54 ad 14 3d"),
                result.TranscriptHashAfterClientFinished);
        }

        private static void AssertFinishedMessage(byte[] message, byte[] verifyData)
        {
            byte type;
            byte[] body;
            Assert.IsTrue(
                TLSHandshakeEncoding.TryParseHandshakeMessage(
                    message,
                    out type,
                    out body));
            Assert.AreEqual(TLS13Constants.HandshakeTypeFinished, type);
            Assert.AreEqual(32, body.Length);
            Assert.AreEqual(36, message.Length);
            CollectionAssert.AreEqual(verifyData, body);
        }

        private static void AssertRejected(Action action)
        {
            try
            {
                action();
                Assert.Fail("Invalid TLS 1.3 Client Finished input was accepted.");
            }
            catch (Exception ex)
            {
                Assert.IsTrue(
                    ex is ArgumentException ||
                    ex is InvalidOperationException);
            }
        }

        private static void AssertRejectedWithMatchingHash(
            RuntimeFlow flow,
            byte[] transcript)
        {
            AssertRejected(delegate
            {
                TLS13ClientFinishedBuilder.Build(
                    flow.KeySchedule.ClientHandshakeTrafficSecret,
                    transcript,
                    TLS13Crypto.Hash(transcript, TLS13HashAlgorithm.Sha256));
            });
        }

        private static RuntimeFlow CreateRuntimeFlow()
        {
            TLS13ClientHelloBuildResult client =
                TLS13ClientHelloBuilder.Build("example.com");
            TLS13ServerHelloBuildResult server =
                TLS13ServerHelloBuilder.Build(client.ClientHelloBytes);
            TLS13KeyScheduleResult keySchedule =
                TLS13KeyScheduleBuilder.Build(
                    client.ClientEphemeralPrivateState,
                    client.ClientKeySharePublic,
                    server.ServerEphemeralPrivateState,
                    server.ServerKeySharePublic,
                    client.ClientHelloBytes,
                    server.ServerHelloBytes);
            Identity identity = CreateEcIdentity();
            TLS13ServerAuthenticationResult authentication =
                TLS13ServerAuthenticationBuilder.Build(
                    client.ClientHelloBytes,
                    server.ServerHelloBytes,
                    identity.CertificateDerBase64,
                    identity.PrivateKeyText);
            TLS13ServerFinishedResult serverFinished =
                TLS13ServerFinishedBuilder.Build(
                    keySchedule.ServerHandshakeTrafficSecret,
                    client.ClientHelloBytes,
                    server.ServerHelloBytes,
                    authentication.ServerAuthenticationBytes,
                    authentication.TranscriptHashAfterCertificateVerify);
            TLS13ApplicationKeyScheduleResult applicationKeySchedule =
                TLS13ApplicationKeyScheduleBuilder.Build(
                    keySchedule.HandshakeSecret,
                    serverFinished.HandshakeTranscriptThroughServerFinished,
                    serverFinished.TranscriptHashAfterServerFinished);

            return new RuntimeFlow
            {
                Client = client,
                Server = server,
                KeySchedule = keySchedule,
                Authentication = authentication,
                ServerFinished = serverFinished,
                ApplicationKeySchedule = applicationKeySchedule
            };
        }

        private static Identity CreateEcIdentity()
        {
            using (ECDsa ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256))
            {
                ECParameters parameters = ecdsa.ExportParameters(true);
                string publicKeyText = SerializeEcdsaKey(parameters, false);
                string privateKeyText = SerializeEcdsaKey(parameters, true);
                byte[] certificateDer;
                string message;
                bool ok = X509CertificateBuilder.TryBuildEndEntityCertificateDer(
                    "CN=server.example",
                    "CN=server.example",
                    publicKeyText,
                    privateKeyText,
                    "01",
                    DateTime.UtcNow.AddDays(-1),
                    DateTime.UtcNow.AddDays(30),
                    "SHA256",
                    "Digital Signature",
                    "ECDSA",
                    "ECDSA",
                    out certificateDer,
                    out message);

                Assert.IsTrue(ok, message);
                return new Identity
                {
                    CertificateDerBase64 = Convert.ToBase64String(certificateDer),
                    PrivateKeyText = privateKeyText
                };
            }
        }

        private static string SerializeEcdsaKey(
            ECParameters parameters,
            bool includePrivate)
        {
            StringBuilder builder = new StringBuilder();
            builder.AppendLine(includePrivate
                ? "-----BEGIN CRYPXURY ECDSA PRIVATE KEY-----"
                : "-----BEGIN CRYPXURY ECDSA PUBLIC KEY-----");
            builder.AppendLine("Algorithm: ECDSA");
            builder.AppendLine("Curve: P256");
            AppendParameter(builder, "QX", parameters.Q.X);
            AppendParameter(builder, "QY", parameters.Q.Y);
            if (includePrivate)
            {
                AppendParameter(builder, "D", parameters.D);
            }

            builder.Append(includePrivate
                ? "-----END CRYPXURY ECDSA PRIVATE KEY-----"
                : "-----END CRYPXURY ECDSA PUBLIC KEY-----");
            return builder.ToString();
        }

        private static void AppendParameter(
            StringBuilder builder,
            string name,
            byte[] value)
        {
            builder.AppendLine(name + ": " + Convert.ToBase64String(value ?? new byte[0]));
        }

        private static byte[] Rfc8448Section3ClientHello()
        {
            return Hex(
                "010000c00303cb34ecb1e78163ba1c38c6dacb196a6dffa21a8d9912ec" +
                "18a2ef6283024dece7000006130113031302010000910000000b00090000" +
                "06736572766572ff01000100000a00140012001d00170018001901000101" +
                "01020103010400230000003300260024001d002099381de560e4bd43d23d" +
                "8e435a7dbafeb3c06e51c13cae4d5413691e529aaf2c002b000302030400" +
                "0d0020001e04030503060302030804080508060401050106010201040205" +
                "0206020202002d00020101001c00024001");
        }

        private static byte[] Rfc8448Section3ServerHello()
        {
            return Hex(
                "020000560303a6af06a4121860dc5e6e60249cd34c95930c8ac5cb1434" +
                "dac155772ed3e2692800130100002e00330024001d0020c9828876112095" +
                "fe66762bdbf7c672e156d6cc253b833df1dd69b1b04e751f0f002b0002" +
                "0304");
        }

        private static byte[] Rfc8448Section3ServerAuthentication()
        {
            return Hex(
                "080000240022000a00140012001d00170018001901000101010201030104" +
                "001c00024001000000000b0001b9000001b50001b0308201ac30820115a0" +
                "03020102020102300d06092a864886f70d01010b0500300e310c300a0603" +
                "5504031303727361301e170d3136303733303031323335395a170d323630" +
                "3733303031323335395a300e310c300a0603550403130372736130819f30" +
                "0d06092a864886f70d010101050003818d0030818902818100b4bb498f82" +
                "79303d980836399b36c6988c0c68de55e1bdb826d3901a2461eafd2de49a" +
                "91d015abbc9a95137ace6c1af19eaa6af98c7ced43120998e187a80ee0" +
                "ccb0524b1b018c3e0b63264d449a6d38e22a5fda430846748030530ef046" +
                "1c8ca9d9efbfae8ea6d1d03e2bd193eff0ab9a8002c47428a6d35a8d88" +
                "d79f7f1e3f0203010001a31a301830090603551d1304023000300b060355" +
                "1d0f0404030205a0300d06092a864886f70d01010b05000381810085aad2" +
                "a0e5b9276b908c65f73a7267170618a54c5f8a7b337d2df7a594365417f2" +
                "eae8f8a58c8f8172f9319cf36b7fd6c55b80f21a03015156726096fd33" +
                "5e5e67f2dbf102702e608ccae6bec1fc63a42a99be5c3eb7107c3c54e9" +
                "b9eb2bd5203b1c3b84e0a8b2f759409ba3eac9d91d402dcc0cc8f89612" +
                "29ac9187b42b4de100000f000084080400805a747c5d88fa9bd2e55ab0" +
                "85a61015b7211f824cd484145ab3ff52f1fda8477b0b7abc90db78e2d33a" +
                "5c141a078653fa6bef780c5ea248eeaaa785c4f394cab6d30bbe8d4859ee" +
                "511f602957b15411ac027671459e46445c9ea58c181e818e95b8c3fb0b" +
                "f3278409d3be152a3da5043e063dda65cdf5aea20d53dfacd42f74f3");
        }

        private static byte[] Rfc8448Section3ServerFinished()
        {
            return Hex(
                "140000209b9b141d906337fbd2cbdce71df4deda" +
                "4ab42c309572cb7fffee5454b78f0718");
        }

        private static byte[] Hex(string value)
        {
            string normalized = value
                .Replace(" ", "")
                .Replace("\r", "")
                .Replace("\n", "")
                .Replace("\t", "");
            Assert.AreEqual(0, normalized.Length % 2);
            byte[] result = new byte[normalized.Length / 2];
            for (int i = 0; i < result.Length; i++)
            {
                result[i] = Convert.ToByte(
                    normalized.Substring(i * 2, 2),
                    16);
            }

            return result;
        }

        private static byte[] Copy(byte[] value)
        {
            byte[] copy = new byte[value.Length];
            Buffer.BlockCopy(value, 0, copy, 0, value.Length);
            return copy;
        }

        private sealed class RuntimeFlow
        {
            public TLS13ClientHelloBuildResult Client;
            public TLS13ServerHelloBuildResult Server;
            public TLS13KeyScheduleResult KeySchedule;
            public TLS13ServerAuthenticationResult Authentication;
            public TLS13ServerFinishedResult ServerFinished;
            public TLS13ApplicationKeyScheduleResult ApplicationKeySchedule;
        }

        private sealed class Identity
        {
            public string CertificateDerBase64;
            public string PrivateKeyText;
        }
    }
}
