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
using Org.BouncyCastle.Asn1.Sec;
using Org.BouncyCastle.Asn1.X9;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math;
using System;
using System.Security.Cryptography;
using System.Text;

namespace UnitTests
{
    [TestClass]
    public class TLS13NamedGroupTest
    {
        [TestMethod]
        public void DefaultBuildersRemainSecp256r1()
        {
            TLS13ClientHelloBuildResult client =
                TLS13ClientHelloBuilder.Build("");
            TLS13ServerHelloBuildResult server =
                TLS13ServerHelloBuilder.Build(client.ClientHelloBytes);
            TLS13KeyScheduleResult schedule = BuildSchedule(client, server);

            Assert.AreEqual(TLS13NamedGroup.Secp256r1, client.NamedGroup);
            Assert.AreEqual(TLS13NamedGroup.Secp256r1, server.NamedGroup);
            Assert.AreEqual(TLS13NamedGroup.Secp256r1, schedule.NamedGroup);
            Assert.AreEqual(65, client.ClientKeySharePublic.Length);
            Assert.AreEqual(65, server.ServerKeySharePublic.Length);
            Assert.AreEqual(32, schedule.ECDHESharedSecret.Length);
            Assert.AreEqual(32, schedule.HandshakeSecret.Length);
            Assert.AreEqual(16, schedule.ClientHandshakeKey.Length);
            Assert.AreEqual(
                TLS13CipherSuite.TlsAes128GcmSha256,
                schedule.CipherSuite);
        }

        [TestMethod]
        public void ComponentSettingsSelectSecp384r1()
        {
            TLS13ClientHello clientPlugin = new TLS13ClientHello();
            TLS13ClientHelloSettings clientSettings =
                (TLS13ClientHelloSettings)clientPlugin.Settings;
            clientSettings.NamedGroup = TLS13NamedGroup.Secp384r1;
            clientPlugin.Execute();

            TLS13ServerHello serverPlugin = new TLS13ServerHello();
            TLS13ServerHelloSettings serverSettings =
                (TLS13ServerHelloSettings)serverPlugin.Settings;
            serverSettings.NamedGroup = TLS13NamedGroup.Secp384r1;
            serverPlugin.ClientHelloBytes = clientPlugin.ClientHelloBytes;
            serverPlugin.Execute();

            Assert.AreEqual(97, clientPlugin.ClientKeySharePublic.Length);
            Assert.AreEqual(97, serverPlugin.ServerKeySharePublic.Length);
            Assert.IsTrue(clientPlugin.ClientHelloSummary.Contains("secp384r1"));
            Assert.IsTrue(serverPlugin.ServerHelloSummary.Contains("secp384r1"));
        }

        [TestMethod]
        public void CipherSuiteSettingsDefaultToAes128AndSelectAes256()
        {
            TLS13ClientHello clientPlugin = new TLS13ClientHello();
            TLS13ClientHelloSettings clientSettings =
                (TLS13ClientHelloSettings)clientPlugin.Settings;
            TLS13ServerHello serverPlugin = new TLS13ServerHello();
            TLS13ServerHelloSettings serverSettings =
                (TLS13ServerHelloSettings)serverPlugin.Settings;

            Assert.AreEqual(
                TLS13CipherSuite.TlsAes128GcmSha256,
                clientSettings.CipherSuite);
            Assert.AreEqual(
                TLS13CipherSuite.TlsAes128GcmSha256,
                serverSettings.CipherSuite);

            clientSettings.CipherSuite = TLS13CipherSuite.TlsAes256GcmSha384;
            serverSettings.CipherSuite = TLS13CipherSuite.TlsAes256GcmSha384;
            clientPlugin.Execute();
            serverPlugin.ClientHelloBytes = clientPlugin.ClientHelloBytes;
            serverPlugin.Execute();

            Assert.AreEqual(
                TLS13Constants.CipherSuiteTlsAes256GcmSha384,
                TLS13CipherSuiteInfo.ParseServerHelloCipherSuite(
                    serverPlugin.ServerHelloBytes));
            Assert.AreEqual(48, clientPlugin.TranscriptHashAfterClientHello.Length);
            Assert.AreEqual(48, serverPlugin.TranscriptHashAfterServerHello.Length);
        }

        [TestMethod]
        public void Aes256Sha384HelloEncodingAndMismatchValidation()
        {
            TLS13ClientHelloBuildResult client = TLS13ClientHelloBuilder.Build(
                "",
                TLS13NamedGroup.Secp256r1,
                TLS13CipherSuite.TlsAes256GcmSha384);
            TLS13ServerHelloBuildResult server = TLS13ServerHelloBuilder.Build(
                client.ClientHelloBytes,
                TLS13NamedGroup.Secp256r1,
                TLS13CipherSuite.TlsAes256GcmSha384);

            Assert.IsTrue(TLS13CipherSuiteInfo.ClientHelloOffersCipherSuite(
                client.ClientHelloBytes,
                TLS13Constants.CipherSuiteTlsAes256GcmSha384));
            Assert.AreEqual(
                TLS13Constants.CipherSuiteTlsAes256GcmSha384,
                TLS13CipherSuiteInfo.ParseServerHelloCipherSuite(
                    server.ServerHelloBytes));

            AssertArgumentException(delegate
            {
                TLS13ServerHelloBuilder.Build(
                    client.ClientHelloBytes,
                    TLS13NamedGroup.Secp256r1,
                    TLS13CipherSuite.TlsAes128GcmSha256);
            });
        }

        [TestMethod]
        public void Sha384KeyScheduleMatchesIndependentImplementation()
        {
            TLS13ClientHelloBuildResult client = TLS13ClientHelloBuilder.Build(
                "",
                TLS13NamedGroup.Secp384r1,
                TLS13CipherSuite.TlsAes256GcmSha384);
            TLS13ServerHelloBuildResult server = TLS13ServerHelloBuilder.Build(
                client.ClientHelloBytes,
                TLS13NamedGroup.Secp384r1,
                TLS13CipherSuite.TlsAes256GcmSha384);
            TLS13KeyScheduleResult schedule = BuildSchedule(client, server);

            byte[] zero48 = new byte[48];
            byte[] early = HmacSha384(zero48, zero48);
            byte[] emptyHash;
            using (SHA384 sha384 = SHA384.Create())
            {
                emptyHash = sha384.ComputeHash(new byte[0]);
            }
            byte[] derived = ExpandLabelSha384(
                early,
                "derived",
                emptyHash,
                48);
            byte[] expectedHandshakeSecret = HmacSha384(
                derived,
                schedule.ECDHESharedSecret);
            byte[] transcriptHash;
            using (SHA384 sha384 = SHA384.Create())
            {
                transcriptHash = sha384.ComputeHash(TLSBinary.Concat(
                    client.ClientHelloBytes,
                    server.ServerHelloBytes));
            }
            byte[] expectedClientTraffic = ExpandLabelSha384(
                expectedHandshakeSecret,
                "c hs traffic",
                transcriptHash,
                48);

            CollectionAssert.AreEqual(expectedHandshakeSecret, schedule.HandshakeSecret);
            CollectionAssert.AreEqual(
                expectedClientTraffic,
                schedule.ClientHandshakeTrafficSecret);
        }

        [TestMethod]
        public void Rfc4231HmacSha384VectorMatchesProductionPrimitive()
        {
            byte[] key = new byte[20];
            for (int i = 0; i < key.Length; i++)
            {
                key[i] = 0x0b;
            }
            byte[] expected = Hex(
                "AFD03944D84895626B0825F4AB46907F15F9DADBE4101EC682AA034C7CEBC59C" +
                "FAEA9EA9076EDE7F4AF152E8B2FA9CB6");

            CollectionAssert.AreEqual(
                expected,
                TLS13Crypto.Hmac(
                    key,
                    Encoding.ASCII.GetBytes("Hi There"),
                    TLS13HashAlgorithm.Sha384));
        }

        [TestMethod]
        public void AllNamedGroupAndCipherSuiteCombinationsCompleteHandshake()
        {
            Identity identity = CreateP256Identity();
            TLS13NamedGroup[] groups =
            {
                TLS13NamedGroup.Secp256r1,
                TLS13NamedGroup.Secp384r1
            };
            TLS13CipherSuite[] suites =
            {
                TLS13CipherSuite.TlsAes128GcmSha256,
                TLS13CipherSuite.TlsAes256GcmSha384
            };

            foreach (TLS13NamedGroup group in groups)
            {
                foreach (TLS13CipherSuite suite in suites)
                {
                    AssertCompleteHandshake(group, suite, identity);
                }
            }
        }

        [TestMethod]
        public void Secp384r1ClientAndServerHelloUseCorrectWireEncoding()
        {
            TLS13ClientHelloBuildResult client =
                TLS13ClientHelloBuilder.Build("example.com", TLS13NamedGroup.Secp384r1);
            TLS13ServerHelloBuildResult server =
                TLS13ServerHelloBuilder.Build(
                    client.ClientHelloBytes,
                    TLS13NamedGroup.Secp384r1);

            ParsedKeyShare clientShare = ParseClientKeyShare(client.ClientHelloBytes);
            ParsedKeyShare serverShare = ParseServerKeyShare(server.ServerHelloBytes);

            Assert.AreEqual(TLS13Constants.NamedGroupSecp384r1, clientShare.Group);
            Assert.AreEqual(TLS13Constants.NamedGroupSecp384r1, serverShare.Group);
            Assert.AreEqual(97, clientShare.PublicPoint.Length);
            Assert.AreEqual(97, serverShare.PublicPoint.Length);
            Assert.AreEqual(0x04, clientShare.PublicPoint[0]);
            Assert.AreEqual(0x04, serverShare.PublicPoint[0]);
            CollectionAssert.AreEqual(client.ClientKeySharePublic, clientShare.PublicPoint);
            CollectionAssert.AreEqual(server.ServerKeySharePublic, serverShare.PublicPoint);
        }

        [TestMethod]
        public void Secp384r1KeyScheduleProducesMatchingSharedSecret()
        {
            TLS13ClientHelloBuildResult client =
                TLS13ClientHelloBuilder.Build("", TLS13NamedGroup.Secp384r1);
            TLS13ServerHelloBuildResult server =
                TLS13ServerHelloBuilder.Build(
                    client.ClientHelloBytes,
                    TLS13NamedGroup.Secp384r1);
            TLS13KeyScheduleResult schedule = BuildSchedule(client, server);

            Assert.IsTrue(schedule.ECDHEAgreementVerified);
            Assert.AreEqual(TLS13NamedGroup.Secp384r1, schedule.NamedGroup);
            Assert.AreEqual(48, schedule.ECDHESharedSecret.Length);
            Assert.AreEqual(32, schedule.HandshakeSecret.Length);
            Assert.AreEqual(32, schedule.ClientHandshakeTrafficSecret.Length);
            Assert.AreEqual(32, schedule.ServerHandshakeTrafficSecret.Length);
        }

        [TestMethod]
        public void ServerRejectsConfiguredGroupWithoutCompatibleClientShare()
        {
            TLS13ClientHelloBuildResult p384Client =
                TLS13ClientHelloBuilder.Build("", TLS13NamedGroup.Secp384r1);

            AssertArgumentException(delegate
            {
                TLS13ServerHelloBuilder.Build(
                    p384Client.ClientHelloBytes,
                    TLS13NamedGroup.Secp256r1);
            });
        }

        [TestMethod]
        public void KeyScheduleRejectsMalformedSecp384r1PublicPoint()
        {
            TLS13ClientHelloBuildResult client =
                TLS13ClientHelloBuilder.Build("", TLS13NamedGroup.Secp384r1);
            TLS13ServerHelloBuildResult server =
                TLS13ServerHelloBuilder.Build(
                    client.ClientHelloBytes,
                    TLS13NamedGroup.Secp384r1);
            byte[] malformed = (byte[])client.ClientKeySharePublic.Clone();
            malformed[0] = 0x05;

            AssertArgumentException(delegate
            {
                TLS13KeyScheduleBuilder.Build(
                    client.ClientEphemeralPrivateState,
                    malformed,
                    server.ServerEphemeralPrivateState,
                    server.ServerKeySharePublic,
                    client.ClientHelloBytes,
                    server.ServerHelloBytes);
            });
        }

        [TestMethod]
        public void KeyScheduleRejectsPrivateKeyFromDifferentGroup()
        {
            TLS13ClientHelloBuildResult p256Client =
                TLS13ClientHelloBuilder.Build("");
            TLS13ClientHelloBuildResult p384Client =
                TLS13ClientHelloBuilder.Build("", TLS13NamedGroup.Secp384r1);
            TLS13ServerHelloBuildResult p384Server =
                TLS13ServerHelloBuilder.Build(
                    p384Client.ClientHelloBytes,
                    TLS13NamedGroup.Secp384r1);

            AssertArgumentException(delegate
            {
                TLS13KeyScheduleBuilder.Build(
                    p256Client.ClientEphemeralPrivateState,
                    p384Client.ClientKeySharePublic,
                    p384Server.ServerEphemeralPrivateState,
                    p384Server.ServerKeySharePublic,
                    p384Client.ClientHelloBytes,
                    p384Server.ServerHelloBytes);
            });
        }

        [TestMethod]
        public void Rfc5903Section82Secp384r1VectorMatchesSharedSecret()
        {
            ECDomainParameters domain = CreateDomain("secp384r1");
            ECPrivateKeyParameters clientPrivate = new ECPrivateKeyParameters(
                new BigInteger(
                    "099F3C7034D4A2C699884D73A375A67F7624EF7C6B3C0F160647B67414DCE655" +
                    "E35B538041E649EE3FAEF896783AB194",
                    16),
                domain);
            ECPrivateKeyParameters serverPrivate = new ECPrivateKeyParameters(
                new BigInteger(
                    "41CB0779B4BDB85D47846725FBEC3C9430FAB46CC8DC5060855CC9BDA0AA2942" +
                    "E0308312916B8ED2960E4BD55A7448FC",
                    16),
                domain);
            byte[] clientPublic = Hex(
                "04" +
                "667842D7D180AC2CDE6F74F37551F55755C7645C20EF73E31634FE72B4C55EE6" +
                "DE3AC808ACB4BDB4C88732AEE95F41AA" +
                "9482ED1FC0EEB9CAFC4984625CCFC23F65032149E0E144ADA024181535A0F38E" +
                "EB9FCFF3C2C947DAE69B4C634573A81C");
            byte[] serverPublic = Hex(
                "04" +
                "E558DBEF53EECDE3D3FCCFC1AEA08A89A987475D12FD950D83CFA41732BC509D" +
                "0D1AC43A0336DEF96FDA41D0774A3571" +
                "DCFBEC7AACF3196472169E838430367F66EEBE3C6E70C416DD5F0C68759DD1FF" +
                "F83FA40142209DFF5EAAD96DB9E6386C");
            byte[] expected = Hex(
                "11187331C279962D93D604243FD592CB9D0A926F422E47187521287E7156C5C4" +
                "D603135569B9E9D09CF5D4A270F59746");

            TLS13KeyScheduleResult result = TLS13KeyScheduleBuilder.Build(
                clientPrivate,
                clientPublic,
                serverPrivate,
                serverPublic,
                BuildClientHello(clientPublic, TLS13NamedGroup.Secp384r1),
                BuildServerHello(serverPublic, TLS13NamedGroup.Secp384r1));

            CollectionAssert.AreEqual(expected, result.ECDHESharedSecret);
        }

        [TestMethod]
        public void CompleteSevenComponentHandshakeSupportsSecp384r1Ecdhe()
        {
            TLS13ClientHelloBuildResult client =
                TLS13ClientHelloBuilder.Build("example.com", TLS13NamedGroup.Secp384r1);
            TLS13ServerHelloBuildResult server =
                TLS13ServerHelloBuilder.Build(
                    client.ClientHelloBytes,
                    TLS13NamedGroup.Secp384r1);
            TLS13KeyScheduleResult schedule = BuildSchedule(client, server);
            Identity identity = CreateP256Identity();
            TLS13ServerAuthenticationResult authentication =
                TLS13ServerAuthenticationBuilder.Build(
                    client.ClientHelloBytes,
                    server.ServerHelloBytes,
                    identity.CertificateDerBase64,
                    identity.PrivateKeyText);
            TLS13ServerFinishedResult serverFinished =
                TLS13ServerFinishedBuilder.Build(
                    schedule.ServerHandshakeTrafficSecret,
                    client.ClientHelloBytes,
                    server.ServerHelloBytes,
                    authentication.ServerAuthenticationBytes,
                    authentication.TranscriptHashAfterCertificateVerify);
            TLS13ApplicationKeyScheduleResult application =
                TLS13ApplicationKeyScheduleBuilder.Build(
                    schedule.HandshakeSecret,
                    serverFinished.HandshakeTranscriptThroughServerFinished,
                    serverFinished.TranscriptHashAfterServerFinished);
            TLS13ClientFinishedResult clientFinished =
                TLS13ClientFinishedBuilder.Build(
                    schedule.ClientHandshakeTrafficSecret,
                    serverFinished.HandshakeTranscriptThroughServerFinished,
                    serverFinished.TranscriptHashAfterServerFinished);

            Assert.AreEqual(TLS13NamedGroup.Secp384r1, schedule.NamedGroup);
            Assert.AreEqual(48, schedule.ECDHESharedSecret.Length);
            Assert.IsTrue(authentication.CertificateKeyPairVerified);
            Assert.IsTrue(authentication.CertificateVerifySignatureVerified);
            Assert.IsTrue(serverFinished.ServerFinishedVerified);
            Assert.IsTrue(application.ApplicationKeyScheduleVerified);
            Assert.IsTrue(clientFinished.ClientFinishedVerified);
            Assert.AreEqual(16, application.ClientApplicationKey.Length);
            Assert.AreEqual(36, clientFinished.ClientFinishedBytes.Length);
        }

        private static TLS13KeyScheduleResult BuildSchedule(
            TLS13ClientHelloBuildResult client,
            TLS13ServerHelloBuildResult server)
        {
            return TLS13KeyScheduleBuilder.Build(
                client.ClientEphemeralPrivateState,
                client.ClientKeySharePublic,
                server.ServerEphemeralPrivateState,
                server.ServerKeySharePublic,
                client.ClientHelloBytes,
                server.ServerHelloBytes);
        }

        private static void AssertCompleteHandshake(
            TLS13NamedGroup group,
            TLS13CipherSuite cipherSuite,
            Identity identity)
        {
            TLS13CipherSuiteParameters parameters =
                TLS13CipherSuiteInfo.GetParameters(cipherSuite);
            TLS13ClientHelloBuildResult client = TLS13ClientHelloBuilder.Build(
                "example.com",
                group,
                cipherSuite);
            TLS13ServerHelloBuildResult server = TLS13ServerHelloBuilder.Build(
                client.ClientHelloBytes,
                group,
                cipherSuite);
            TLS13KeyScheduleResult schedule = BuildSchedule(client, server);
            TLS13ServerAuthenticationResult authentication =
                TLS13ServerAuthenticationBuilder.Build(
                    client.ClientHelloBytes,
                    server.ServerHelloBytes,
                    identity.CertificateDerBase64,
                    identity.PrivateKeyText);
            TLS13ServerFinishedResult serverFinished =
                TLS13ServerFinishedBuilder.Build(
                    schedule.ServerHandshakeTrafficSecret,
                    client.ClientHelloBytes,
                    server.ServerHelloBytes,
                    authentication.ServerAuthenticationBytes,
                    authentication.TranscriptHashAfterCertificateVerify);
            TLS13ApplicationKeyScheduleResult application =
                TLS13ApplicationKeyScheduleBuilder.Build(
                    schedule.HandshakeSecret,
                    serverFinished.HandshakeTranscriptThroughServerFinished,
                    serverFinished.TranscriptHashAfterServerFinished);
            TLS13ClientFinishedResult clientFinished =
                TLS13ClientFinishedBuilder.Build(
                    schedule.ClientHandshakeTrafficSecret,
                    serverFinished.HandshakeTranscriptThroughServerFinished,
                    serverFinished.TranscriptHashAfterServerFinished);

            Assert.AreEqual(cipherSuite, schedule.CipherSuite);
            Assert.AreEqual(parameters.HashLength, schedule.HandshakeSecret.Length);
            Assert.AreEqual(parameters.HashLength, schedule.ClientHandshakeTrafficSecret.Length);
            Assert.AreEqual(parameters.HashLength, schedule.ServerHandshakeTrafficSecret.Length);
            Assert.AreEqual(parameters.HashLength, authentication.TranscriptHashAfterCertificateVerify.Length);
            Assert.AreEqual(cipherSuite, authentication.CipherSuite);
            Assert.AreEqual(parameters.HashLength, serverFinished.ServerFinishedKey.Length);
            Assert.AreEqual(parameters.HashLength, serverFinished.ServerFinishedVerifyData.Length);
            Assert.AreEqual(
                TLSHandshakeEncoding.HeaderLength + parameters.HashLength,
                serverFinished.ServerFinishedBytes.Length);
            Assert.AreEqual(parameters.HashLength, application.MasterSecret.Length);
            Assert.AreEqual(parameters.HashLength, application.ClientApplicationTrafficSecret.Length);
            Assert.AreEqual(parameters.HashLength, application.ServerApplicationTrafficSecret.Length);
            Assert.AreEqual(parameters.HashLength, application.ExporterMasterSecret.Length);
            Assert.AreEqual(parameters.KeyLength, schedule.ClientHandshakeKey.Length);
            Assert.AreEqual(parameters.KeyLength, schedule.ServerHandshakeKey.Length);
            Assert.AreEqual(parameters.KeyLength, application.ClientApplicationKey.Length);
            Assert.AreEqual(parameters.KeyLength, application.ServerApplicationKey.Length);
            Assert.AreEqual(12, schedule.ClientHandshakeIV.Length);
            Assert.AreEqual(12, schedule.ServerHandshakeIV.Length);
            Assert.AreEqual(12, application.ClientApplicationIV.Length);
            Assert.AreEqual(12, application.ServerApplicationIV.Length);
            Assert.AreEqual(parameters.HashLength, clientFinished.ClientFinishedKey.Length);
            Assert.AreEqual(parameters.HashLength, clientFinished.ClientFinishedVerifyData.Length);
            Assert.AreEqual(
                TLSHandshakeEncoding.HeaderLength + parameters.HashLength,
                clientFinished.ClientFinishedBytes.Length);
            Assert.IsTrue(authentication.CertificateVerifySignatureVerified);
            Assert.IsTrue(serverFinished.ServerFinishedVerified);
            Assert.IsTrue(application.ApplicationKeyScheduleVerified);
            Assert.IsTrue(clientFinished.ClientFinishedVerified);
        }

        private static byte[] HmacSha384(byte[] key, byte[] data)
        {
            using (HMACSHA384 hmac = new HMACSHA384(key))
            {
                return hmac.ComputeHash(data);
            }
        }

        private static byte[] ExpandLabelSha384(
            byte[] secret,
            string label,
            byte[] context,
            int length)
        {
            byte[] labelBytes = Encoding.ASCII.GetBytes("tls13 " + label);
            byte[] info = TLSBinary.Concat(
                TLSBinary.WriteUInt16(length),
                new byte[] { (byte)labelBytes.Length },
                labelBytes,
                new byte[] { (byte)context.Length },
                context);
            byte[] result = new byte[length];
            byte[] previous = new byte[0];
            int offset = 0;
            byte counter = 1;
            while (offset < length)
            {
                previous = HmacSha384(
                    secret,
                    TLSBinary.Concat(previous, info, new byte[] { counter }));
                int count = Math.Min(previous.Length, length - offset);
                Buffer.BlockCopy(previous, 0, result, offset, count);
                offset += count;
                counter++;
            }
            return result;
        }

        private static byte[] BuildClientHello(
            byte[] publicPoint,
            TLS13NamedGroup namedGroup)
        {
            byte[] keyShareEntry = TLSBinary.Concat(
                TLSBinary.WriteUInt16(TLS13NamedGroupInfo.GetCodePoint(namedGroup)),
                TLSBinary.EncodeOpaqueVectorUInt16(publicPoint));
            byte[] keyShareExtension = BuildExtension(
                TLS13Constants.ExtensionKeyShare,
                TLSBinary.EncodeOpaqueVectorUInt16(keyShareEntry));
            byte[] body = TLSBinary.Concat(
                TLSBinary.WriteUInt16(TLS13Constants.LegacyVersion),
                new byte[32],
                TLSBinary.EncodeOpaqueVectorUInt8(new byte[0]),
                TLSBinary.EncodeOpaqueVectorUInt16(
                    TLSBinary.WriteUInt16(TLS13Constants.CipherSuiteTlsAes128GcmSha256)),
                TLSBinary.EncodeOpaqueVectorUInt8(new byte[] { 0x00 }),
                TLSBinary.EncodeOpaqueVectorUInt16(keyShareExtension));
            return TLSHandshakeEncoding.BuildHandshakeMessage(
                TLS13Constants.HandshakeTypeClientHello,
                body);
        }

        private static byte[] BuildServerHello(
            byte[] publicPoint,
            TLS13NamedGroup namedGroup)
        {
            byte[] keyShare = TLSBinary.Concat(
                TLSBinary.WriteUInt16(TLS13NamedGroupInfo.GetCodePoint(namedGroup)),
                TLSBinary.EncodeOpaqueVectorUInt16(publicPoint));
            byte[] body = TLSBinary.Concat(
                TLSBinary.WriteUInt16(TLS13Constants.LegacyVersion),
                new byte[32],
                TLSBinary.EncodeOpaqueVectorUInt8(new byte[0]),
                TLSBinary.WriteUInt16(TLS13Constants.CipherSuiteTlsAes128GcmSha256),
                new byte[] { 0x00 },
                TLSBinary.EncodeOpaqueVectorUInt16(
                    BuildExtension(TLS13Constants.ExtensionKeyShare, keyShare)));
            return TLSHandshakeEncoding.BuildHandshakeMessage(
                TLS13Constants.HandshakeTypeServerHello,
                body);
        }

        private static byte[] BuildExtension(int extensionType, byte[] data)
        {
            return TLSBinary.Concat(
                TLSBinary.WriteUInt16(extensionType),
                TLSBinary.EncodeOpaqueVectorUInt16(data));
        }

        private static ParsedKeyShare ParseClientKeyShare(byte[] clientHello)
        {
            byte type;
            byte[] body;
            Assert.IsTrue(TLSHandshakeEncoding.TryParseHandshakeMessage(clientHello, out type, out body));
            int offset = 2 + 32;
            offset += 1 + body[offset];
            int suitesLength = TLSBinary.ReadUInt16(body, offset);
            offset += 2 + suitesLength;
            offset += 1 + body[offset];
            int extensionsLength = TLSBinary.ReadUInt16(body, offset);
            offset += 2;
            byte[] extension = FindExtension(body, offset, extensionsLength, TLS13Constants.ExtensionKeyShare);
            int group = TLSBinary.ReadUInt16(extension, 2);
            int pointLength = TLSBinary.ReadUInt16(extension, 4);
            return new ParsedKeyShare(group, Slice(extension, 6, pointLength));
        }

        private static ParsedKeyShare ParseServerKeyShare(byte[] serverHello)
        {
            byte type;
            byte[] body;
            Assert.IsTrue(TLSHandshakeEncoding.TryParseHandshakeMessage(serverHello, out type, out body));
            int offset = 2 + 32;
            offset += 1 + body[offset];
            offset += 2 + 1;
            int extensionsLength = TLSBinary.ReadUInt16(body, offset);
            offset += 2;
            byte[] extension = FindExtension(body, offset, extensionsLength, TLS13Constants.ExtensionKeyShare);
            int group = TLSBinary.ReadUInt16(extension, 0);
            int pointLength = TLSBinary.ReadUInt16(extension, 2);
            return new ParsedKeyShare(group, Slice(extension, 4, pointLength));
        }

        private static byte[] FindExtension(
            byte[] body,
            int offset,
            int length,
            int expectedType)
        {
            int end = offset + length;
            while (offset < end)
            {
                int type = TLSBinary.ReadUInt16(body, offset);
                int extensionLength = TLSBinary.ReadUInt16(body, offset + 2);
                offset += 4;
                if (type == expectedType)
                {
                    return Slice(body, offset, extensionLength);
                }
                offset += extensionLength;
            }
            Assert.Fail("Expected extension was not found.");
            return new byte[0];
        }

        private static ECDomainParameters CreateDomain(string curveName)
        {
            X9ECParameters curve = SecNamedCurves.GetByName(curveName);
            return new ECDomainParameters(
                curve.Curve,
                curve.G,
                curve.N,
                curve.H,
                curve.GetSeed());
        }

        private static Identity CreateP256Identity()
        {
            using (ECDsa ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256))
            {
                ECParameters parameters = ecdsa.ExportParameters(true);
                string publicKey = SerializeEcdsaKey(parameters, false);
                string privateKey = SerializeEcdsaKey(parameters, true);
                byte[] certificateDer;
                string message;
                bool ok = X509CertificateBuilder.TryBuildEndEntityCertificateDer(
                    "CN=server.example",
                    "CN=server.example",
                    publicKey,
                    privateKey,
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
                    PrivateKeyText = privateKey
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
            builder.AppendLine("QX: " + Convert.ToBase64String(parameters.Q.X));
            builder.AppendLine("QY: " + Convert.ToBase64String(parameters.Q.Y));
            if (includePrivate)
            {
                builder.AppendLine("D: " + Convert.ToBase64String(parameters.D));
            }
            builder.Append(includePrivate
                ? "-----END CRYPXURY ECDSA PRIVATE KEY-----"
                : "-----END CRYPXURY ECDSA PUBLIC KEY-----");
            return builder.ToString();
        }

        private static void AssertArgumentException(Action action)
        {
            try
            {
                action();
                Assert.Fail("Invalid named-group input was accepted.");
            }
            catch (ArgumentException)
            {
            }
        }

        private static byte[] Hex(string value)
        {
            byte[] result = new byte[value.Length / 2];
            for (int i = 0; i < result.Length; i++)
            {
                result[i] = Convert.ToByte(value.Substring(i * 2, 2), 16);
            }
            return result;
        }

        private static byte[] Slice(byte[] data, int offset, int length)
        {
            byte[] result = new byte[length];
            Buffer.BlockCopy(data, offset, result, 0, length);
            return result;
        }

        private sealed class ParsedKeyShare
        {
            public ParsedKeyShare(int group, byte[] publicPoint)
            {
                Group = group;
                PublicPoint = publicPoint;
            }

            public int Group { get; private set; }
            public byte[] PublicPoint { get; private set; }
        }

        private sealed class Identity
        {
            public string CertificateDerBase64 { get; set; }
            public string PrivateKeyText { get; set; }
        }
    }
}
