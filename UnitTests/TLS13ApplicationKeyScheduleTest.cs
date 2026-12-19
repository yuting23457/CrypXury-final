using CrypTool.Plugins.PKIShared;
using CrypTool.Plugins.TLS13ApplicationKeySchedule;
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
    public class TLS13ApplicationKeyScheduleTest
    {
        [TestMethod]
        public void ApplicationKeyScheduleDerivesPostServerFinishedSecrets()
        {
            RuntimeFlow flow = CreateRuntimeFlow();

            TLS13ApplicationKeyScheduleResult result =
                TLS13ApplicationKeyScheduleBuilder.Build(
                    flow.KeySchedule.HandshakeSecret,
                    flow.ServerFinished.HandshakeTranscriptThroughServerFinished,
                    flow.ServerFinished.TranscriptHashAfterServerFinished);

            Assert.IsTrue(result.TranscriptConsistencyVerified);
            Assert.IsTrue(result.ApplicationKeyScheduleVerified);
            Assert.AreEqual(32, result.SecondDerivedSecret.Length);
            Assert.AreEqual(32, result.MasterSecret.Length);
            Assert.AreEqual(32, result.ClientApplicationTrafficSecret.Length);
            Assert.AreEqual(32, result.ServerApplicationTrafficSecret.Length);
            Assert.AreEqual(32, result.ExporterMasterSecret.Length);
            Assert.AreEqual(16, result.ClientApplicationKey.Length);
            Assert.AreEqual(12, result.ClientApplicationIV.Length);
            Assert.AreEqual(16, result.ServerApplicationKey.Length);
            Assert.AreEqual(12, result.ServerApplicationIV.Length);
            Assert.IsFalse(ByteArrayEquals(
                result.ClientApplicationTrafficSecret,
                result.ServerApplicationTrafficSecret));
            Assert.IsFalse(ByteArrayEquals(
                result.ClientApplicationKey,
                result.ServerApplicationKey));

            CollectionAssert.AreEqual(
                TLS13Hkdf.DeriveSecretFromMessages(
                    result.MasterSecret,
                    "c ap traffic",
                    flow.ServerFinished.HandshakeTranscriptThroughServerFinished,
                    TLS13HashAlgorithm.Sha256),
                result.ClientApplicationTrafficSecret);
            CollectionAssert.AreEqual(
                TLS13Hkdf.DeriveSecretFromMessages(
                    result.MasterSecret,
                    "s ap traffic",
                    flow.ServerFinished.HandshakeTranscriptThroughServerFinished,
                    TLS13HashAlgorithm.Sha256),
                result.ServerApplicationTrafficSecret);
            CollectionAssert.AreEqual(
                TLS13Hkdf.DeriveSecretFromMessages(
                    result.MasterSecret,
                    "exp master",
                    flow.ServerFinished.HandshakeTranscriptThroughServerFinished,
                    TLS13HashAlgorithm.Sha256),
                result.ExporterMasterSecret);
        }

        [TestMethod]
        public void PluginExecutesAndClearsStaleOutputsAfterFailure()
        {
            RuntimeFlow flow = CreateRuntimeFlow();
            TLS13ApplicationKeySchedule plugin =
                new TLS13ApplicationKeySchedule();
            plugin.HandshakeSecret = flow.KeySchedule.HandshakeSecret;
            plugin.HandshakeTranscriptThroughServerFinished =
                flow.ServerFinished.HandshakeTranscriptThroughServerFinished;
            plugin.TranscriptHashAfterServerFinished =
                flow.ServerFinished.TranscriptHashAfterServerFinished;

            plugin.Execute();

            Assert.IsTrue(plugin.TranscriptConsistencyVerified);
            Assert.IsTrue(plugin.ApplicationKeyScheduleVerified);
            Assert.AreEqual(32, plugin.SecondDerivedSecret.Length);
            Assert.AreEqual(32, plugin.MasterSecret.Length);
            Assert.AreEqual(32, plugin.ClientApplicationTrafficSecret.Length);
            Assert.AreEqual(32, plugin.ServerApplicationTrafficSecret.Length);
            Assert.AreEqual(32, plugin.ExporterMasterSecret.Length);
            Assert.AreEqual(16, plugin.ClientApplicationKey.Length);
            Assert.AreEqual(12, plugin.ClientApplicationIV.Length);
            Assert.AreEqual(16, plugin.ServerApplicationKey.Length);
            Assert.AreEqual(12, plugin.ServerApplicationIV.Length);

            plugin.HandshakeSecret = new byte[31];
            plugin.Execute();

            Assert.AreEqual(0, plugin.SecondDerivedSecret.Length);
            Assert.AreEqual(0, plugin.MasterSecret.Length);
            Assert.AreEqual(0, plugin.ClientApplicationTrafficSecret.Length);
            Assert.AreEqual(0, plugin.ServerApplicationTrafficSecret.Length);
            Assert.AreEqual(0, plugin.ExporterMasterSecret.Length);
            Assert.AreEqual(0, plugin.ClientApplicationKey.Length);
            Assert.AreEqual(0, plugin.ClientApplicationIV.Length);
            Assert.AreEqual(0, plugin.ServerApplicationKey.Length);
            Assert.AreEqual(0, plugin.ServerApplicationIV.Length);
            Assert.IsFalse(plugin.TranscriptConsistencyVerified);
            Assert.IsFalse(plugin.ApplicationKeyScheduleVerified);
        }

        [TestMethod]
        public void InvalidInputsAreRejected()
        {
            RuntimeFlow flow = CreateRuntimeFlow();

            AssertRejected(delegate
            {
                TLS13ApplicationKeyScheduleBuilder.Build(
                    new byte[31],
                    flow.ServerFinished.HandshakeTranscriptThroughServerFinished,
                    flow.ServerFinished.TranscriptHashAfterServerFinished);
            });

            AssertRejected(delegate
            {
                TLS13ApplicationKeyScheduleBuilder.Build(
                    flow.KeySchedule.HandshakeSecret,
                    new byte[0],
                    flow.ServerFinished.TranscriptHashAfterServerFinished);
            });

            AssertRejected(delegate
            {
                TLS13ApplicationKeyScheduleBuilder.Build(
                    flow.KeySchedule.HandshakeSecret,
                    flow.ServerFinished.HandshakeTranscriptThroughServerFinished,
                    new byte[31]);
            });

            byte[] wrongHash = Copy(
                flow.ServerFinished.TranscriptHashAfterServerFinished);
            wrongHash[0] ^= 0x01;
            AssertRejected(delegate
            {
                TLS13ApplicationKeyScheduleBuilder.Build(
                    flow.KeySchedule.HandshakeSecret,
                    flow.ServerFinished.HandshakeTranscriptThroughServerFinished,
                    wrongHash);
            });

            byte[] malformedFinishedTranscript = Copy(
                flow.ServerFinished.HandshakeTranscriptThroughServerFinished);
            malformedFinishedTranscript[malformedFinishedTranscript.Length - 35] =
                TLS13Constants.HandshakeTypeCertificate;
            byte[] malformedHash = TLS13Crypto.Hash(
                malformedFinishedTranscript,
                TLS13HashAlgorithm.Sha256);
            AssertRejected(delegate
            {
                TLS13ApplicationKeyScheduleBuilder.Build(
                    flow.KeySchedule.HandshakeSecret,
                    malformedFinishedTranscript,
                    malformedHash);
            });
        }

        [TestMethod]
        public void ApplicationKeyScheduleDoesNotExposeResumptionClientFinishedRecordOrAlert()
        {
            PropertyInfo[] properties =
                typeof(TLS13ApplicationKeySchedule).GetProperties();

            for (int i = 0; i < properties.Length; i++)
            {
                string name = properties[i].Name;
                Assert.IsFalse(
                    name.IndexOf(
                        "ResumptionMasterSecret",
                        StringComparison.OrdinalIgnoreCase) >= 0);
                Assert.IsFalse(
                    name.IndexOf(
                        "ClientFinished",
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
        public void Rfc8448Section3ApplicationKeyScheduleMatchesPublishedValues()
        {
            byte[] handshakeSecret = Hex(
                "1d c8 26 e9 36 06 aa 6f dc 0a ad c1 2f 74 1b 01" +
                "04 6a a6 b9 9f 69 1e d2 21 a9 f0 ca 04 3f be ac");
            byte[] transcript = TLSBinary.Concat(
                Rfc8448Section3ClientHello(),
                Rfc8448Section3ServerHello(),
                Rfc8448Section3ServerAuthentication(),
                Rfc8448Section3ServerFinished());
            byte[] transcriptHashThroughServerFinished = Hex(
                "96 08 10 2a 0f 1c cc 6d b6 25 0b 7b 7e 41 7b 1a" +
                "00 0e aa da 3d aa e4 77 7a 76 86 c9 ff 83 df 13");

            CollectionAssert.AreEqual(
                transcriptHashThroughServerFinished,
                TLS13Crypto.Hash(transcript, TLS13HashAlgorithm.Sha256));

            TLS13ApplicationKeyScheduleResult result =
                TLS13ApplicationKeyScheduleBuilder.Build(
                    handshakeSecret,
                    transcript,
                    transcriptHashThroughServerFinished);

            CollectionAssert.AreEqual(
                Hex(
                    "43 de 77 e0 c7 77 13 85 9a 94 4d b9 db 25 90 b5" +
                    "31 90 a6 5b 3e e2 e4 f1 2d d7 a0 bb 7c e2 54 b4"),
                result.SecondDerivedSecret);
            CollectionAssert.AreEqual(
                Hex(
                    "18 df 06 84 3d 13 a0 8b f2 a4 49 84 4c 5f 8a 47" +
                    "80 01 bc 4d 4c 62 79 84 d5 a4 1d a8 d0 40 29 19"),
                result.MasterSecret);
            CollectionAssert.AreEqual(
                Hex(
                    "9e 40 64 6c e7 9a 7f 9d c0 5a f8 88 9b ce 65 52" +
                    "87 5a fa 0b 06 df 00 87 f7 92 eb b7 c1 75 04 a5"),
                result.ClientApplicationTrafficSecret);
            CollectionAssert.AreEqual(
                Hex(
                    "a1 1a f9 f0 55 31 f8 56 ad 47 11 6b 45 a9 50 32" +
                    "82 04 b4 f4 4b fb 6b 3a 4b 4f 1f 3f cb 63 16 43"),
                result.ServerApplicationTrafficSecret);
            CollectionAssert.AreEqual(
                Hex(
                    "fe 22 f8 81 17 6e da 18 eb 8f 44 52 9e 67 92 c5" +
                    "0c 9a 3f 89 45 2f 68 d8 ae 31 1b 43 09 d3 cf 50"),
                result.ExporterMasterSecret);
            CollectionAssert.AreEqual(
                Hex("17 42 2d da 59 6e d5 d9 ac d8 90 e3 c6 3f 50 51"),
                result.ClientApplicationKey);
            CollectionAssert.AreEqual(
                Hex("5b 78 92 3d ee 08 57 90 33 e5 23 d9"),
                result.ClientApplicationIV);
            CollectionAssert.AreEqual(
                Hex("9f 02 28 3b 6c 9c 07 ef c2 6b b9 f2 ac 92 e3 56"),
                result.ServerApplicationKey);
            CollectionAssert.AreEqual(
                Hex("cf 78 2b 88 dd 83 54 9a ad f1 e9 84"),
                result.ServerApplicationIV);
        }

        private static void AssertRejected(Action action)
        {
            try
            {
                action();
                Assert.Fail("Invalid TLS 1.3 Application Key Schedule input was accepted.");
            }
            catch (Exception ex)
            {
                Assert.IsTrue(
                    ex is ArgumentException ||
                    ex is InvalidOperationException);
            }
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

            return new RuntimeFlow
            {
                Client = client,
                Server = server,
                KeySchedule = keySchedule,
                Authentication = authentication,
                ServerFinished = serverFinished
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

        private static bool ByteArrayEquals(byte[] left, byte[] right)
        {
            if (left == null || right == null || left.Length != right.Length)
            {
                return false;
            }

            for (int i = 0; i < left.Length; i++)
            {
                if (left[i] != right[i])
                {
                    return false;
                }
            }

            return true;
        }

        private sealed class RuntimeFlow
        {
            public TLS13ClientHelloBuildResult Client;
            public TLS13ServerHelloBuildResult Server;
            public TLS13KeyScheduleResult KeySchedule;
            public TLS13ServerAuthenticationResult Authentication;
            public TLS13ServerFinishedResult ServerFinished;
        }

        private sealed class Identity
        {
            public string CertificateDerBase64;
            public string PrivateKeyText;
        }
    }
}
