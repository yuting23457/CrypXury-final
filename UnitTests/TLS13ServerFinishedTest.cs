using CrypTool.Plugins.PKIShared;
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
    public class TLS13ServerFinishedTest
    {
        [TestMethod]
        public void ServerFinishedBuildsVerifyDataAndTranscriptCheckpoint()
        {
            RuntimeFlow flow = CreateRuntimeFlow();

            TLS13ServerFinishedResult result =
                TLS13ServerFinishedBuilder.Build(
                    flow.KeySchedule.ServerHandshakeTrafficSecret,
                    flow.Client.ClientHelloBytes,
                    flow.Server.ServerHelloBytes,
                    flow.Authentication.ServerAuthenticationBytes,
                    flow.Authentication.TranscriptHashAfterCertificateVerify);

            Assert.IsTrue(result.TranscriptConsistencyVerified);
            Assert.IsTrue(result.ServerFinishedVerified);
            Assert.AreEqual(32, result.ServerFinishedKey.Length);
            Assert.AreEqual(32, result.ServerFinishedVerifyData.Length);
            AssertFinishedMessage(result.ServerFinishedBytes, result.ServerFinishedVerifyData);

            byte[] expectedTranscript = TLSBinary.Concat(
                flow.Client.ClientHelloBytes,
                flow.Server.ServerHelloBytes,
                flow.Authentication.ServerAuthenticationBytes,
                result.ServerFinishedBytes);
            CollectionAssert.AreEqual(
                expectedTranscript,
                result.HandshakeTranscriptThroughServerFinished);
            CollectionAssert.AreEqual(
                TLS13Crypto.Hash(expectedTranscript, TLS13HashAlgorithm.Sha256),
                result.TranscriptHashAfterServerFinished);

            byte[] expectedVerifyData = TLS13Crypto.Hmac(
                result.ServerFinishedKey,
                flow.Authentication.TranscriptHashAfterCertificateVerify,
                TLS13HashAlgorithm.Sha256);
            CollectionAssert.AreEqual(
                expectedVerifyData,
                result.ServerFinishedVerifyData);
        }

        [TestMethod]
        public void PluginExecutesAndClearsStaleOutputsAfterFailure()
        {
            RuntimeFlow flow = CreateRuntimeFlow();
            TLS13ServerFinished plugin = new TLS13ServerFinished();
            plugin.ServerHandshakeTrafficSecret =
                flow.KeySchedule.ServerHandshakeTrafficSecret;
            plugin.ClientHelloBytes = flow.Client.ClientHelloBytes;
            plugin.ServerHelloBytes = flow.Server.ServerHelloBytes;
            plugin.ServerAuthenticationBytes =
                flow.Authentication.ServerAuthenticationBytes;
            plugin.TranscriptHashAfterCertificateVerify =
                flow.Authentication.TranscriptHashAfterCertificateVerify;

            plugin.Execute();

            Assert.IsTrue(plugin.TranscriptConsistencyVerified);
            Assert.IsTrue(plugin.ServerFinishedVerified);
            Assert.AreEqual(36, plugin.ServerFinishedBytes.Length);
            Assert.AreEqual(32, plugin.ServerFinishedKey.Length);
            Assert.AreEqual(32, plugin.ServerFinishedVerifyData.Length);

            plugin.ServerHandshakeTrafficSecret = new byte[31];
            plugin.Execute();

            Assert.AreEqual(0, plugin.ServerFinishedBytes.Length);
            Assert.AreEqual(0, plugin.ServerFinishedKey.Length);
            Assert.AreEqual(0, plugin.ServerFinishedVerifyData.Length);
            Assert.AreEqual(0, plugin.TranscriptHashAfterServerFinished.Length);
            Assert.AreEqual(0, plugin.HandshakeTranscriptThroughServerFinished.Length);
            Assert.IsFalse(plugin.TranscriptConsistencyVerified);
            Assert.IsFalse(plugin.ServerFinishedVerified);
        }

        [TestMethod]
        public void InvalidInputsAreRejected()
        {
            RuntimeFlow flow = CreateRuntimeFlow();

            AssertRejected(delegate
            {
                TLS13ServerFinishedBuilder.Build(
                    new byte[31],
                    flow.Client.ClientHelloBytes,
                    flow.Server.ServerHelloBytes,
                    flow.Authentication.ServerAuthenticationBytes,
                    flow.Authentication.TranscriptHashAfterCertificateVerify);
            });

            AssertRejected(delegate
            {
                TLS13ServerFinishedBuilder.Build(
                    flow.KeySchedule.ServerHandshakeTrafficSecret,
                    flow.Server.ServerHelloBytes,
                    flow.Server.ServerHelloBytes,
                    flow.Authentication.ServerAuthenticationBytes,
                    flow.Authentication.TranscriptHashAfterCertificateVerify);
            });

            byte[] malformedServerHello = Copy(flow.Server.ServerHelloBytes);
            malformedServerHello[1] ^= 0x01;
            AssertRejected(delegate
            {
                TLS13ServerFinishedBuilder.Build(
                    flow.KeySchedule.ServerHandshakeTrafficSecret,
                    flow.Client.ClientHelloBytes,
                    malformedServerHello,
                    flow.Authentication.ServerAuthenticationBytes,
                    flow.Authentication.TranscriptHashAfterCertificateVerify);
            });

            byte[] wrongHash = Copy(flow.Authentication.TranscriptHashAfterCertificateVerify);
            wrongHash[0] ^= 0x01;
            AssertRejected(delegate
            {
                TLS13ServerFinishedBuilder.Build(
                    flow.KeySchedule.ServerHandshakeTrafficSecret,
                    flow.Client.ClientHelloBytes,
                    flow.Server.ServerHelloBytes,
                    flow.Authentication.ServerAuthenticationBytes,
                    wrongHash);
            });
        }

        [TestMethod]
        public void ServerAuthenticationMessageOrderIsStrict()
        {
            RuntimeFlow flow = CreateRuntimeFlow();
            byte[] wrongOrder = TLSBinary.Concat(
                flow.Authentication.CertificateBytes,
                flow.Authentication.EncryptedExtensionsBytes,
                flow.Authentication.CertificateVerifyBytes);
            byte[] missingMessage = TLSBinary.Concat(
                flow.Authentication.EncryptedExtensionsBytes,
                flow.Authentication.CertificateBytes);
            byte[] extraMessage = TLSBinary.Concat(
                flow.Authentication.ServerAuthenticationBytes,
                flow.Authentication.EncryptedExtensionsBytes);
            byte[] truncated = Copy(flow.Authentication.ServerAuthenticationBytes);
            Array.Resize(ref truncated, truncated.Length - 1);

            AssertRejectedServerAuthentication(flow, wrongOrder);
            AssertRejectedServerAuthentication(flow, missingMessage);
            AssertRejectedServerAuthentication(flow, extraMessage);
            AssertRejectedServerAuthentication(flow, truncated);
        }

        [TestMethod]
        public void ServerFinishedDoesNotExposeApplicationOrMasterSecrets()
        {
            PropertyInfo[] properties =
                typeof(TLS13ServerFinished).GetProperties();

            for (int i = 0; i < properties.Length; i++)
            {
                string name = properties[i].Name;
                Assert.IsFalse(
                    name.IndexOf("MasterSecret", StringComparison.OrdinalIgnoreCase) >= 0);
                Assert.IsFalse(
                    name.IndexOf("ApplicationTrafficSecret", StringComparison.OrdinalIgnoreCase) >= 0);
                Assert.IsFalse(
                    name.IndexOf("ExporterMasterSecret", StringComparison.OrdinalIgnoreCase) >= 0);
                Assert.IsFalse(
                    name.IndexOf("ResumptionMasterSecret", StringComparison.OrdinalIgnoreCase) >= 0);
                Assert.IsFalse(
                    name.IndexOf("ClientFinished", StringComparison.OrdinalIgnoreCase) >= 0);
            }
        }

        [TestMethod]
        public void Rfc8448Section3ServerFinishedMatchesPublishedValues()
        {
            byte[] clientHello = Rfc8448Section3ClientHello();
            byte[] serverHello = Rfc8448Section3ServerHello();
            byte[] serverAuthentication = Rfc8448Section3ServerAuthentication();
            byte[] transcriptHashAfterCertificateVerify =
                TranscriptHash(clientHello, serverHello, serverAuthentication);
            byte[] serverHandshakeTrafficSecret = Hex(
                "b67b7d690cc16c4e75e54213cb2d37b4" +
                "e9c912bcded9105d42befd59d391ad38");

            TLS13ServerFinishedResult result =
                TLS13ServerFinishedBuilder.Build(
                    serverHandshakeTrafficSecret,
                    clientHello,
                    serverHello,
                    serverAuthentication,
                    transcriptHashAfterCertificateVerify);

            CollectionAssert.AreEqual(
                Hex(
                    "008d3b66f816ea559f96b537e885c31f" +
                    "c068bf492c652f01f288a1d8cdc19fc8"),
                result.ServerFinishedKey);
            CollectionAssert.AreEqual(
                Hex(
                    "9b9b141d906337fbd2cbdce71df4deda" +
                    "4ab42c309572cb7fffee5454b78f0718"),
                result.ServerFinishedVerifyData);
            CollectionAssert.AreEqual(
                Hex(
                    "140000209b9b141d906337fbd2cbdce7" +
                    "1df4deda4ab42c309572cb7fffee5454b78f0718"),
                result.ServerFinishedBytes);
        }

        [TestMethod]
        public void Rfc8448Section3TranscriptThroughFinishedUsesPublishedHandshakeBytes()
        {
            byte[] clientHello = Rfc8448Section3ClientHello();
            byte[] serverHello = Rfc8448Section3ServerHello();
            byte[] serverAuthentication = Rfc8448Section3ServerAuthentication();
            byte[] transcriptHashAfterCertificateVerify =
                TranscriptHash(clientHello, serverHello, serverAuthentication);
            TLS13ServerFinishedResult result =
                TLS13ServerFinishedBuilder.Build(
                    Hex(
                        "b67b7d690cc16c4e75e54213cb2d37b4" +
                        "e9c912bcded9105d42befd59d391ad38"),
                    clientHello,
                    serverHello,
                    serverAuthentication,
                    transcriptHashAfterCertificateVerify);

            byte[] expectedTranscript = TLSBinary.Concat(
                clientHello,
                serverHello,
                serverAuthentication,
                result.ServerFinishedBytes);
            CollectionAssert.AreEqual(
                expectedTranscript,
                result.HandshakeTranscriptThroughServerFinished);
            CollectionAssert.AreEqual(
                TLS13Crypto.Hash(expectedTranscript, TLS13HashAlgorithm.Sha256),
                result.TranscriptHashAfterServerFinished);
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
                Assert.Fail("Invalid TLS 1.3 Server Finished input was accepted.");
            }
            catch (Exception ex)
            {
                Assert.IsTrue(
                    ex is ArgumentException ||
                    ex is InvalidOperationException);
            }
        }

        private static void AssertRejectedServerAuthentication(
            RuntimeFlow flow,
            byte[] serverAuthenticationBytes)
        {
            AssertRejected(delegate
            {
                TLS13ServerFinishedBuilder.Build(
                    flow.KeySchedule.ServerHandshakeTrafficSecret,
                    flow.Client.ClientHelloBytes,
                    flow.Server.ServerHelloBytes,
                    serverAuthenticationBytes,
                    flow.Authentication.TranscriptHashAfterCertificateVerify);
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

            return new RuntimeFlow
            {
                Client = client,
                Server = server,
                KeySchedule = keySchedule,
                Authentication = authentication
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

        private static byte[] TranscriptHash(params byte[][] messages)
        {
            TLS13Transcript transcript =
                new TLS13Transcript(TLS13HashAlgorithm.Sha256);
            for (int i = 0; i < messages.Length; i++)
            {
                byte[] bytes = messages[i];
                int offset = 0;
                while (offset < bytes.Length)
                {
                    int length = TLSHandshakeEncoding.HeaderLength +
                        TLSBinary.ReadUInt24(bytes, offset + 1);
                    transcript.AppendHandshakeMessage(Slice(bytes, offset, length));
                    offset += length;
                }
            }

            return transcript.ComputeHash();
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

        private static byte[] Slice(byte[] data, int offset, int length)
        {
            byte[] result = new byte[length];
            Buffer.BlockCopy(data, offset, result, 0, length);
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
        }

        private sealed class Identity
        {
            public string CertificateDerBase64;
            public string PrivateKeyText;
        }
    }
}
