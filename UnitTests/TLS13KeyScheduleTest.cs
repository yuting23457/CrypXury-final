using CrypTool.Plugins.TLS13ClientHello;
using CrypTool.Plugins.TLS13KeySchedule;
using CrypTool.Plugins.TLS13ServerHello;
using CrypTool.Plugins.TLSShared;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Org.BouncyCastle.Asn1.Sec;
using Org.BouncyCastle.Asn1.X9;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math;
using System;
using System.Reflection;
using System.Security.Cryptography;
using BcECPoint = Org.BouncyCastle.Math.EC.ECPoint;

namespace UnitTests
{
    [TestClass]
    public class TLS13KeyScheduleTest
    {
        [TestMethod]
        public void KeyScheduleDerivesHandshakeSecretsFromRealEcdhe()
        {
            TLS13ClientHelloBuildResult client =
                TLS13ClientHelloBuilder.Build("example.com");
            TLS13ServerHelloBuildResult server =
                TLS13ServerHelloBuilder.Build(client.ClientHelloBytes);

            TLS13KeyScheduleResult result = TLS13KeyScheduleBuilder.Build(
                client.ClientEphemeralPrivateState,
                client.ClientKeySharePublic,
                server.ServerEphemeralPrivateState,
                server.ServerKeySharePublic,
                client.ClientHelloBytes,
                server.ServerHelloBytes);

            Assert.IsTrue(result.ECDHEAgreementVerified);
            Assert.AreEqual(32, result.ECDHESharedSecret.Length);
            Assert.AreEqual(32, result.EarlySecret.Length);
            Assert.AreEqual(32, result.DerivedSecret.Length);
            Assert.AreEqual(32, result.HandshakeSecret.Length);
            Assert.AreEqual(32, result.ClientHandshakeTrafficSecret.Length);
            Assert.AreEqual(32, result.ServerHandshakeTrafficSecret.Length);
            Assert.IsFalse(ByteArrayEquals(
                result.ClientHandshakeTrafficSecret,
                result.ServerHandshakeTrafficSecret));
            Assert.AreEqual(16, result.ClientHandshakeKey.Length);
            Assert.AreEqual(16, result.ServerHandshakeKey.Length);
            Assert.AreEqual(12, result.ClientHandshakeIV.Length);
            Assert.AreEqual(12, result.ServerHandshakeIV.Length);

            byte[] expectedTranscriptHash;
            using (SHA256 sha256 = SHA256.Create())
            {
                expectedTranscriptHash = sha256.ComputeHash(
                    TLSBinary.Concat(
                        client.ClientHelloBytes,
                        server.ServerHelloBytes));
            }

            CollectionAssert.AreEqual(
                expectedTranscriptHash,
                result.TranscriptHashAfterServerHello);
        }

        [TestMethod]
        public void PluginExecutesAndDoesNotExposeApplicationOrFinishedOutputs()
        {
            TLS13ClientHelloBuildResult client =
                TLS13ClientHelloBuilder.Build("example.com");
            TLS13ServerHelloBuildResult server =
                TLS13ServerHelloBuilder.Build(client.ClientHelloBytes);
            TLS13KeySchedule plugin = new TLS13KeySchedule();
            plugin.ClientEphemeralPrivateState =
                client.ClientEphemeralPrivateState;
            plugin.ClientKeySharePublic = client.ClientKeySharePublic;
            plugin.ServerEphemeralPrivateState =
                server.ServerEphemeralPrivateState;
            plugin.ServerKeySharePublic = server.ServerKeySharePublic;
            plugin.ClientHelloBytes = client.ClientHelloBytes;
            plugin.ServerHelloBytes = server.ServerHelloBytes;

            plugin.Execute();

            Assert.IsTrue(plugin.ECDHEAgreementVerified);
            Assert.AreEqual(32, plugin.ECDHESharedSecret.Length);
            StringAssert.Contains(
                plugin.KeyScheduleSummary,
                "Application traffic secrets are intentionally not derived");

            PropertyInfo[] properties = typeof(TLS13KeySchedule).GetProperties();
            for (int i = 0; i < properties.Length; i++)
            {
                Assert.IsFalse(
                    properties[i].Name.IndexOf(
                        "ApplicationTrafficSecret",
                        StringComparison.OrdinalIgnoreCase) >= 0);
                Assert.IsFalse(
                    properties[i].Name.IndexOf(
                        "VerifyData",
                        StringComparison.OrdinalIgnoreCase) >= 0);
            }
        }

        [TestMethod]
        public void InvalidAndMismatchedStateFailsSafely()
        {
            TLS13ClientHelloBuildResult client =
                TLS13ClientHelloBuilder.Build("");
            TLS13ServerHelloBuildResult server =
                TLS13ServerHelloBuilder.Build(client.ClientHelloBytes);

            AssertRejected(
                null,
                client.ClientKeySharePublic,
                server.ServerEphemeralPrivateState,
                server.ServerKeySharePublic,
                client.ClientHelloBytes,
                server.ServerHelloBytes);

            byte[] invalidPoint = Copy(client.ClientKeySharePublic);
            invalidPoint[0] = 0x05;
            AssertRejected(
                client.ClientEphemeralPrivateState,
                invalidPoint,
                server.ServerEphemeralPrivateState,
                server.ServerKeySharePublic,
                client.ClientHelloBytes,
                server.ServerHelloBytes);

            TLS13ClientHelloBuildResult otherClient =
                TLS13ClientHelloBuilder.Build("");
            AssertRejected(
                otherClient.ClientEphemeralPrivateState,
                client.ClientKeySharePublic,
                server.ServerEphemeralPrivateState,
                server.ServerKeySharePublic,
                client.ClientHelloBytes,
                server.ServerHelloBytes);

            TLS13ServerHelloBuildResult otherServer =
                TLS13ServerHelloBuilder.Build(client.ClientHelloBytes);
            AssertRejected(
                client.ClientEphemeralPrivateState,
                client.ClientKeySharePublic,
                otherServer.ServerEphemeralPrivateState,
                server.ServerKeySharePublic,
                client.ClientHelloBytes,
                server.ServerHelloBytes);
        }

        [TestMethod]
        public void TamperedHandshakeKeyShareIsRejected()
        {
            TLS13ClientHelloBuildResult client =
                TLS13ClientHelloBuilder.Build("");
            TLS13ServerHelloBuildResult server =
                TLS13ServerHelloBuilder.Build(client.ClientHelloBytes);

            AssertRejected(
                client.ClientEphemeralPrivateState,
                client.ClientKeySharePublic,
                server.ServerEphemeralPrivateState,
                server.ServerKeySharePublic,
                TamperClientHelloKeyShare(client.ClientHelloBytes),
                server.ServerHelloBytes);

            AssertRejected(
                client.ClientEphemeralPrivateState,
                client.ClientKeySharePublic,
                server.ServerEphemeralPrivateState,
                server.ServerKeySharePublic,
                client.ClientHelloBytes,
                TamperServerHelloKeyShare(server.ServerHelloBytes));
        }

        [TestMethod]
        public void Rfc8448_KeySchedule_MatchesPublishedHandshakeSecrets()
        {
            // RFC 8448 Section 3 uses X25519 in the trace. This test validates
            // TLS 1.3 HKDF key-schedule semantics independently of the runtime
            // secp256r1 ECDHE implementation.
            byte[] inputSecret = Hex(
                "8b d4 05 4f b5 5b 9d 63 fd fb ac f9 f0 4b 9f 0d" +
                "35 e6 d6 3f 53 75 63 ef d4 62 72 90 0f 89 49 2d");
            byte[] transcriptHashAfterServerHello = Hex(
                "86 0c 06 ed c0 78 58 ee 8e 78 f0 e7 42 8c 58 ed" +
                "d6 b4 3f 2c a3 e6 e9 5f 02 ed 06 3c f0 e1 ca d8");

            byte[] earlySecret = TLS13Hkdf.Extract(
                new byte[32],
                new byte[32],
                TLS13HashAlgorithm.Sha256);
            CollectionAssert.AreEqual(
                Hex(
                    "33 ad 0a 1c 60 7e c0 3b 09 e6 cd 98 93 68 0c e2" +
                    "10 ad f3 00 aa 1f 26 60 e1 b2 2e 10 f1 70 f9 2a"),
                earlySecret);

            byte[] emptyHash = TLS13Crypto.Hash(
                new byte[0],
                TLS13HashAlgorithm.Sha256);
            byte[] derivedSecret = TLS13Hkdf.DeriveSecret(
                earlySecret,
                "derived",
                emptyHash,
                TLS13HashAlgorithm.Sha256);
            CollectionAssert.AreEqual(
                Hex(
                    "6f 26 15 a1 08 c7 02 c5 67 8f 54 fc 9d ba b6 97" +
                    "16 c0 76 18 9c 48 25 0c eb ea c3 57 6c 36 11 ba"),
                derivedSecret);
            CollectionAssert.AreEqual(
                Hex(
                    "00 20 0d 74 6c 73 31 33 20 64 65 72 69 76 65 64" +
                    "20 e3 b0 c4 42 98 fc 1c 14 9a fb f4 c8 99 6f b9" +
                    "24 27 ae 41 e4 64 9b 93 4c a4 95 99 1b 78 52 b8 55"),
                TLS13Hkdf.EncodeHkdfLabel("derived", emptyHash, 32));

            byte[] handshakeSecret = TLS13Hkdf.Extract(
                derivedSecret,
                inputSecret,
                TLS13HashAlgorithm.Sha256);
            CollectionAssert.AreEqual(
                Hex(
                    "1d c8 26 e9 36 06 aa 6f dc 0a ad c1 2f 74 1b 01" +
                    "04 6a a6 b9 9f 69 1e d2 21 a9 f0 ca 04 3f be ac"),
                handshakeSecret);

            byte[] clientHandshakeTrafficSecret = TLS13Hkdf.DeriveSecret(
                handshakeSecret,
                "c hs traffic",
                transcriptHashAfterServerHello,
                TLS13HashAlgorithm.Sha256);
            CollectionAssert.AreEqual(
                Hex(
                    "b3 ed db 12 6e 06 7f 35 a7 80 b3 ab f4 5e 2d 8f" +
                    "3b 1a 95 07 38 f5 2e 96 00 74 6a 0e 27 a5 5a 21"),
                clientHandshakeTrafficSecret);
            CollectionAssert.AreEqual(
                Hex(
                    "00 20 12 74 6c 73 31 33 20 63 20 68 73 20 74 72" +
                    "61 66 66 69 63 20 86 0c 06 ed c0 78 58 ee 8e 78" +
                    "f0 e7 42 8c 58 ed d6 b4 3f 2c a3 e6 e9 5f 02 ed" +
                    "06 3c f0 e1 ca d8"),
                TLS13Hkdf.EncodeHkdfLabel(
                    "c hs traffic",
                    transcriptHashAfterServerHello,
                    32));

            byte[] serverHandshakeTrafficSecret = TLS13Hkdf.DeriveSecret(
                handshakeSecret,
                "s hs traffic",
                transcriptHashAfterServerHello,
                TLS13HashAlgorithm.Sha256);
            CollectionAssert.AreEqual(
                Hex(
                    "b6 7b 7d 69 0c c1 6c 4e 75 e5 42 13 cb 2d 37 b4" +
                    "e9 c9 12 bc de d9 10 5d 42 be fd 59 d3 91 ad 38"),
                serverHandshakeTrafficSecret);
            CollectionAssert.AreEqual(
                Hex(
                    "00 20 12 74 6c 73 31 33 20 73 20 68 73 20 74 72" +
                    "61 66 66 69 63 20 86 0c 06 ed c0 78 58 ee 8e 78" +
                    "f0 e7 42 8c 58 ed d6 b4 3f 2c a3 e6 e9 5f 02 ed" +
                    "06 3c f0 e1 ca d8"),
                TLS13Hkdf.EncodeHkdfLabel(
                    "s hs traffic",
                    transcriptHashAfterServerHello,
                    32));

            CollectionAssert.AreEqual(
                Hex("db fa a6 93 d1 76 2c 5b 66 6a f5 d9 50 25 8d 01"),
                TLS13Hkdf.ExpandLabel(
                    clientHandshakeTrafficSecret,
                    "key",
                    new byte[0],
                    16,
                    TLS13HashAlgorithm.Sha256));
            CollectionAssert.AreEqual(
                Hex("5b d3 c7 1b 83 6e 0b 76 bb 73 26 5f"),
                TLS13Hkdf.ExpandLabel(
                    clientHandshakeTrafficSecret,
                    "iv",
                    new byte[0],
                    12,
                    TLS13HashAlgorithm.Sha256));
            CollectionAssert.AreEqual(
                Hex("3f ce 51 60 09 c2 17 27 d0 f2 e4 e8 6e e4 03 bc"),
                TLS13Hkdf.ExpandLabel(
                    serverHandshakeTrafficSecret,
                    "key",
                    new byte[0],
                    16,
                    TLS13HashAlgorithm.Sha256));
            CollectionAssert.AreEqual(
                Hex("5d 31 3e b2 67 12 76 ee 13 00 0b 30"),
                TLS13Hkdf.ExpandLabel(
                    serverHandshakeTrafficSecret,
                    "iv",
                    new byte[0],
                    12,
                    TLS13HashAlgorithm.Sha256));
        }

        [TestMethod]
        public void Rfc5903_P256EcdhVector_MatchesExpectedSharedSecret()
        {
            ECDomainParameters domain = CreateSecp256r1Domain();
            ECPrivateKeyParameters clientPrivate =
                new ECPrivateKeyParameters(
                    new BigInteger(
                        "C88F01F510D9AC3F70A292DAA2316DE544E9AAB8AFE84049C62A9C57862D1433",
                        16),
                    domain);
            ECPrivateKeyParameters serverPrivate =
                new ECPrivateKeyParameters(
                    new BigInteger(
                        "C6EF9C5D78AE012A011164ACB397CE2088685D8F06BF9BE0B283AB46476BEE53",
                        16),
                    domain);
            byte[] clientPublic = Hex(
                "04" +
                "DAD0B65394221CF9B051E1FECA5787D098DFE637FC90B9EF945D0C3772581180" +
                "5271A0461CDB8252D61F1C456FA3E59AB1F45B33ACCF5F58389E0577B8990BB3");
            byte[] serverPublic = Hex(
                "04" +
                "D12DFB5289C8D4F81208B70270398C342296970A0BCCB74C736FC7554494BF63" +
                "56FBF3CA366CC23E8157854C13C58D6AAC23F046ADA30F8353E74F33039872AB");
            byte[] expectedSharedSecret = Hex(
                "D6840F6B42F6EDAFD13116E0E12565202FEF8E9ECE7DCE03812464D04B9442DE");
            byte[] clientHello = BuildDeterministicClientHello(clientPublic);
            byte[] serverHello = BuildDeterministicServerHello(serverPublic);

            TLS13KeyScheduleResult result = TLS13KeyScheduleBuilder.Build(
                clientPrivate,
                clientPublic,
                serverPrivate,
                serverPublic,
                clientHello,
                serverHello);

            CollectionAssert.AreEqual(
                expectedSharedSecret,
                result.ECDHESharedSecret);
        }

        [TestMethod]
        public void DeterministicVectorMatchesIndependentComputation()
        {
            ECDomainParameters domain = CreateSecp256r1Domain();
            ECPrivateKeyParameters clientPrivate =
                new ECPrivateKeyParameters(
                    new BigInteger("1234567890123456789012345678901234567890"),
                    domain);
            ECPrivateKeyParameters serverPrivate =
                new ECPrivateKeyParameters(
                    new BigInteger("2234567890123456789012345678901234567890"),
                    domain);
            byte[] clientPublic = PublicPointFromPrivate(clientPrivate);
            byte[] serverPublic = PublicPointFromPrivate(serverPrivate);
            byte[] clientHello = BuildDeterministicClientHello(clientPublic);
            byte[] serverHello = BuildDeterministicServerHello(serverPublic);

            TLS13KeyScheduleResult result = TLS13KeyScheduleBuilder.Build(
                clientPrivate,
                clientPublic,
                serverPrivate,
                serverPublic,
                clientHello,
                serverHello);

            byte[] independentShared =
                IndependentEcdheSharedSecret(clientPrivate, serverPublic);
            CollectionAssert.AreEqual(
                independentShared,
                result.ECDHESharedSecret);

            byte[] independentTranscriptHash;
            using (SHA256 sha256 = SHA256.Create())
            {
                independentTranscriptHash = sha256.ComputeHash(
                    TLSBinary.Concat(clientHello, serverHello));
            }

            IndependentSchedule independent =
                IndependentKeySchedule(
                    independentShared,
                    independentTranscriptHash);

            CollectionAssert.AreEqual(
                independent.EarlySecret,
                result.EarlySecret);
            CollectionAssert.AreEqual(
                independent.DerivedSecret,
                result.DerivedSecret);
            CollectionAssert.AreEqual(
                independent.HandshakeSecret,
                result.HandshakeSecret);
            CollectionAssert.AreEqual(
                independent.ClientHandshakeTrafficSecret,
                result.ClientHandshakeTrafficSecret);
            CollectionAssert.AreEqual(
                independent.ServerHandshakeTrafficSecret,
                result.ServerHandshakeTrafficSecret);
            CollectionAssert.AreEqual(
                independent.ClientHandshakeKey,
                result.ClientHandshakeKey);
            CollectionAssert.AreEqual(
                independent.ClientHandshakeIV,
                result.ClientHandshakeIV);
            CollectionAssert.AreEqual(
                independent.ServerHandshakeKey,
                result.ServerHandshakeKey);
            CollectionAssert.AreEqual(
                independent.ServerHandshakeIV,
                result.ServerHandshakeIV);
        }

        private static void AssertRejected(
            ECPrivateKeyParameters clientPrivate,
            byte[] clientPublic,
            ECPrivateKeyParameters serverPrivate,
            byte[] serverPublic,
            byte[] clientHello,
            byte[] serverHello)
        {
            try
            {
                TLS13KeyScheduleBuilder.Build(
                    clientPrivate,
                    clientPublic,
                    serverPrivate,
                    serverPublic,
                    clientHello,
                    serverHello);
                Assert.Fail("Invalid TLS 1.3 key schedule input was accepted.");
            }
            catch (Exception ex)
            {
                Assert.IsTrue(
                    ex is ArgumentException ||
                    ex is InvalidOperationException);
            }
        }

        private static byte[] BuildDeterministicClientHello(byte[] publicPoint)
        {
            byte[] keyShareEntry = TLSBinary.Concat(
                TLSBinary.WriteUInt16(TLS13Constants.NamedGroupSecp256r1),
                TLSBinary.EncodeOpaqueVectorUInt16(publicPoint));
            byte[] keyShareExtension = BuildExtension(
                TLS13Constants.ExtensionKeyShare,
                TLSBinary.EncodeOpaqueVectorUInt16(keyShareEntry));
            byte[] body = TLSBinary.Concat(
                TLSBinary.WriteUInt16(TLS13Constants.LegacyVersion),
                new byte[32],
                TLSBinary.EncodeOpaqueVectorUInt8(new byte[0]),
                TLSBinary.EncodeOpaqueVectorUInt16(
                    TLSBinary.WriteUInt16(
                        TLS13Constants.CipherSuiteTlsAes128GcmSha256)),
                TLSBinary.EncodeOpaqueVectorUInt8(new byte[] { 0x00 }),
                TLSBinary.EncodeOpaqueVectorUInt16(keyShareExtension));

            return TLSHandshakeEncoding.BuildHandshakeMessage(
                TLS13Constants.HandshakeTypeClientHello,
                body);
        }

        private static byte[] BuildDeterministicServerHello(byte[] publicPoint)
        {
            byte[] keyShareExtension = BuildExtension(
                TLS13Constants.ExtensionKeyShare,
                TLSBinary.Concat(
                    TLSBinary.WriteUInt16(TLS13Constants.NamedGroupSecp256r1),
                    TLSBinary.EncodeOpaqueVectorUInt16(publicPoint)));
            byte[] body = TLSBinary.Concat(
                TLSBinary.WriteUInt16(TLS13Constants.LegacyVersion),
                RepeatByte(0x11, 32),
                TLSBinary.EncodeOpaqueVectorUInt8(new byte[0]),
                TLSBinary.WriteUInt16(
                    TLS13Constants.CipherSuiteTlsAes128GcmSha256),
                new byte[] { 0x00 },
                TLSBinary.EncodeOpaqueVectorUInt16(keyShareExtension));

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

        private static byte[] TamperClientHelloKeyShare(byte[] message)
        {
            byte[] copy = Copy(message);
            copy[copy.Length - 1] ^= 0x01;
            return copy;
        }

        private static byte[] TamperServerHelloKeyShare(byte[] message)
        {
            byte[] copy = Copy(message);
            copy[copy.Length - 1] ^= 0x01;
            return copy;
        }

        private static byte[] PublicPointFromPrivate(
            ECPrivateKeyParameters privateKey)
        {
            return privateKey.Parameters.G
                .Multiply(privateKey.D)
                .Normalize()
                .GetEncoded(false);
        }

        private static byte[] IndependentEcdheSharedSecret(
            ECPrivateKeyParameters privateKey,
            byte[] peerPublic)
        {
            ECDomainParameters domain = CreateSecp256r1Domain();
            BcECPoint point = domain.Curve.DecodePoint(peerPublic).Normalize();
            BigInteger sharedX = point.Multiply(privateKey.D)
                .Normalize()
                .AffineXCoord
                .ToBigInteger();
            return ToFixedUnsigned(sharedX, 32);
        }

        private static IndependentSchedule IndependentKeySchedule(
            byte[] sharedSecret,
            byte[] transcriptHash)
        {
            byte[] zero = new byte[32];
            IndependentSchedule schedule = new IndependentSchedule();
            schedule.EarlySecret = HmacSha256(zero, zero);
            byte[] emptyHash;
            using (SHA256 sha256 = SHA256.Create())
            {
                emptyHash = sha256.ComputeHash(new byte[0]);
            }

            schedule.DerivedSecret = HkdfExpandLabel(
                schedule.EarlySecret,
                "derived",
                emptyHash,
                32);
            schedule.HandshakeSecret =
                HmacSha256(schedule.DerivedSecret, sharedSecret);
            schedule.ClientHandshakeTrafficSecret = HkdfExpandLabel(
                schedule.HandshakeSecret,
                "c hs traffic",
                transcriptHash,
                32);
            schedule.ServerHandshakeTrafficSecret = HkdfExpandLabel(
                schedule.HandshakeSecret,
                "s hs traffic",
                transcriptHash,
                32);
            schedule.ClientHandshakeKey = HkdfExpandLabel(
                schedule.ClientHandshakeTrafficSecret,
                "key",
                new byte[0],
                16);
            schedule.ClientHandshakeIV = HkdfExpandLabel(
                schedule.ClientHandshakeTrafficSecret,
                "iv",
                new byte[0],
                12);
            schedule.ServerHandshakeKey = HkdfExpandLabel(
                schedule.ServerHandshakeTrafficSecret,
                "key",
                new byte[0],
                16);
            schedule.ServerHandshakeIV = HkdfExpandLabel(
                schedule.ServerHandshakeTrafficSecret,
                "iv",
                new byte[0],
                12);
            return schedule;
        }

        private static byte[] HkdfExpandLabel(
            byte[] secret,
            string label,
            byte[] context,
            int length)
        {
            byte[] fullLabel = System.Text.Encoding.ASCII.GetBytes(
                "tls13 " + label);
            byte[] info = TLSBinary.Concat(
                TLSBinary.WriteUInt16(length),
                new byte[] { (byte)fullLabel.Length },
                fullLabel,
                new byte[] { (byte)context.Length },
                context);
            return HkdfExpand(secret, info, length);
        }

        private static byte[] HkdfExpand(byte[] prk, byte[] info, int length)
        {
            byte[] result = new byte[length];
            byte[] previous = new byte[0];
            int generated = 0;
            byte counter = 1;
            while (generated < length)
            {
                previous = HmacSha256(
                    prk,
                    TLSBinary.Concat(previous, info, new byte[] { counter }));
                int toCopy = Math.Min(previous.Length, length - generated);
                Buffer.BlockCopy(previous, 0, result, generated, toCopy);
                generated += toCopy;
                counter++;
            }

            return result;
        }

        private static byte[] HmacSha256(byte[] key, byte[] data)
        {
            using (HMACSHA256 hmac = new HMACSHA256(key))
            {
                return hmac.ComputeHash(data);
            }
        }

        private static ECDomainParameters CreateSecp256r1Domain()
        {
            X9ECParameters curve = SecNamedCurves.GetByName("secp256r1");
            return new ECDomainParameters(
                curve.Curve,
                curve.G,
                curve.N,
                curve.H,
                curve.GetSeed());
        }

        private static byte[] ToFixedUnsigned(BigInteger value, int length)
        {
            byte[] unsigned = value.ToByteArrayUnsigned();
            byte[] result = new byte[length];
            Buffer.BlockCopy(
                unsigned,
                0,
                result,
                length - unsigned.Length,
                unsigned.Length);
            return result;
        }

        private static byte[] RepeatByte(byte value, int length)
        {
            byte[] result = new byte[length];
            for (int i = 0; i < result.Length; i++)
            {
                result[i] = value;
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
            if (left.Length != right.Length)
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

        private sealed class IndependentSchedule
        {
            public byte[] EarlySecret;
            public byte[] DerivedSecret;
            public byte[] HandshakeSecret;
            public byte[] ClientHandshakeTrafficSecret;
            public byte[] ServerHandshakeTrafficSecret;
            public byte[] ClientHandshakeKey;
            public byte[] ClientHandshakeIV;
            public byte[] ServerHandshakeKey;
            public byte[] ServerHandshakeIV;
        }
    }
}
