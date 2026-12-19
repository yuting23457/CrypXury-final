using CrypTool.Plugins.TLS13ClientHello;
using CrypTool.Plugins.TLSShared;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Org.BouncyCastle.Asn1.Sec;
using Org.BouncyCastle.Asn1.X9;
using Org.BouncyCastle.Crypto.Parameters;
using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using BcECPoint = Org.BouncyCastle.Math.EC.ECPoint;

namespace UnitTests
{
    [TestClass]
    public class TLS13ClientHelloTest
    {
        [TestMethod]
        public void ClientHelloWithoutSniHasRequiredWireFields()
        {
            TLS13ClientHelloBuildResult result =
                TLS13ClientHelloBuilder.Build("");
            ParsedClientHello parsed =
                ParsedClientHello.Parse(result.ClientHelloBytes);

            Assert.AreEqual(TLS13Constants.HandshakeTypeClientHello, parsed.HandshakeType);
            Assert.AreEqual(result.BodyLength, parsed.BodyLength);
            Assert.AreEqual(TLS13Constants.LegacyVersion, parsed.LegacyVersion);
            Assert.AreEqual(32, parsed.Random.Length);
            CollectionAssert.AreEqual(
                new byte[] { 0x13, 0x01 },
                parsed.CipherSuites);
            CollectionAssert.AreEqual(
                new byte[] { 0x00 },
                parsed.LegacyCompressionMethods);
            Assert.IsFalse(parsed.Extensions.ContainsKey(TLS13Constants.ExtensionServerName));

            CollectionAssert.AreEqual(
                new byte[] { 0x02, 0x03, 0x04 },
                parsed.Extensions[TLS13Constants.ExtensionSupportedVersions]);
            CollectionAssert.AreEqual(
                new byte[] { 0x00, 0x02, 0x00, 0x17 },
                parsed.Extensions[TLS13Constants.ExtensionSupportedGroups]);
            CollectionAssert.AreEqual(
                new byte[] { 0x00, 0x02, 0x04, 0x03 },
                parsed.Extensions[TLS13Constants.ExtensionSignatureAlgorithms]);

            ParsedKeyShare keyShare =
                ParsedKeyShare.Parse(
                    parsed.Extensions[TLS13Constants.ExtensionKeyShare]);
            Assert.AreEqual(TLS13Constants.NamedGroupSecp256r1, keyShare.Group);
            Assert.AreEqual(65, keyShare.PublicPoint.Length);
            Assert.AreEqual(0x04, keyShare.PublicPoint[0]);
            CollectionAssert.AreEqual(result.ClientKeySharePublic, keyShare.PublicPoint);
        }

        [TestMethod]
        public void ClientHelloWithSniSerializesServerNameExtension()
        {
            TLS13ClientHelloBuildResult result =
                TLS13ClientHelloBuilder.Build("example.com");
            ParsedClientHello parsed =
                ParsedClientHello.Parse(result.ClientHelloBytes);

            Assert.IsTrue(parsed.Extensions.ContainsKey(TLS13Constants.ExtensionServerName));
            Assert.AreEqual(
                "example.com",
                ParseServerName(parsed.Extensions[TLS13Constants.ExtensionServerName]));
        }

        [TestMethod]
        public void KeySharePublicPointIsValidAndMatchesPrivateKey()
        {
            TLS13ClientHelloBuildResult result =
                TLS13ClientHelloBuilder.Build("");

            X9ECParameters curve = SecNamedCurves.GetByName("secp256r1");
            ECDomainParameters domain = result.ClientEphemeralPrivateState.Parameters;
            BcECPoint decodedPoint = curve.Curve.DecodePoint(result.ClientKeySharePublic);
            Assert.IsFalse(decodedPoint.IsInfinity);
            Assert.IsTrue(decodedPoint.IsValid());

            byte[] expectedPublic =
                domain.G.Multiply(result.ClientEphemeralPrivateState.D)
                    .Normalize()
                    .GetEncoded(false);

            CollectionAssert.AreEqual(expectedPublic, result.ClientKeySharePublic);
        }

        [TestMethod]
        public void TranscriptHashAndBase64MatchCanonicalBytes()
        {
            TLS13ClientHello plugin = new TLS13ClientHello();
            TLS13ClientHelloSettings settings =
                (TLS13ClientHelloSettings)plugin.Settings;
            settings.ServerName = "example.com";

            plugin.Execute();

            CollectionAssert.AreEqual(
                plugin.ClientHelloBytes,
                Convert.FromBase64String(plugin.ClientHelloBase64));

            byte[] expectedHash;
            using (SHA256 sha256 = SHA256.Create())
            {
                expectedHash = sha256.ComputeHash(plugin.ClientHelloBytes);
            }

            CollectionAssert.AreEqual(
                expectedHash,
                plugin.TranscriptHashAfterClientHello);
            CollectionAssert.AreEqual(
                plugin.TranscriptHashAfterClientHello,
                Convert.FromBase64String(
                    plugin.TranscriptHashAfterClientHelloBase64));
        }

        private static string ParseServerName(byte[] extensionData)
        {
            int listLength = TLSBinary.ReadUInt16(extensionData, 0);
            Assert.AreEqual(extensionData.Length - 2, listLength);
            Assert.AreEqual(0x00, extensionData[2]);

            int nameLength = TLSBinary.ReadUInt16(extensionData, 3);
            Assert.AreEqual(extensionData.Length - 5, nameLength);

            return System.Text.Encoding.ASCII.GetString(
                extensionData,
                5,
                nameLength);
        }

        private sealed class ParsedClientHello
        {
            public byte HandshakeType;
            public int BodyLength;
            public int LegacyVersion;
            public byte[] Random;
            public byte[] CipherSuites;
            public byte[] LegacyCompressionMethods;
            public Dictionary<int, byte[]> Extensions;

            public static ParsedClientHello Parse(byte[] message)
            {
                byte type;
                byte[] body;
                Assert.IsTrue(
                    TLSHandshakeEncoding.TryParseHandshakeMessage(
                        message,
                        out type,
                        out body));

                int offset = 0;
                ParsedClientHello parsed = new ParsedClientHello();
                parsed.HandshakeType = type;
                parsed.BodyLength = body.Length;
                parsed.LegacyVersion = TLSBinary.ReadUInt16(body, offset);
                offset += 2;

                parsed.Random = Slice(body, offset, 32);
                offset += 32;

                int sessionIdLength = body[offset];
                offset += 1 + sessionIdLength;

                int cipherSuiteLength = TLSBinary.ReadUInt16(body, offset);
                offset += 2;
                parsed.CipherSuites = Slice(body, offset, cipherSuiteLength);
                offset += cipherSuiteLength;

                int compressionLength = body[offset];
                offset++;
                parsed.LegacyCompressionMethods =
                    Slice(body, offset, compressionLength);
                offset += compressionLength;

                int extensionsLength = TLSBinary.ReadUInt16(body, offset);
                offset += 2;
                Assert.AreEqual(body.Length, offset + extensionsLength);
                parsed.Extensions =
                    ParseExtensions(body, offset, extensionsLength);

                return parsed;
            }
        }

        private sealed class ParsedKeyShare
        {
            public int Group;
            public byte[] PublicPoint;

            public static ParsedKeyShare Parse(byte[] extensionData)
            {
                int vectorLength = TLSBinary.ReadUInt16(extensionData, 0);
                Assert.AreEqual(extensionData.Length - 2, vectorLength);

                ParsedKeyShare keyShare = new ParsedKeyShare();
                keyShare.Group = TLSBinary.ReadUInt16(extensionData, 2);
                int publicLength = TLSBinary.ReadUInt16(extensionData, 4);
                Assert.AreEqual(extensionData.Length - 6, publicLength);
                keyShare.PublicPoint = Slice(extensionData, 6, publicLength);

                return keyShare;
            }
        }

        private static Dictionary<int, byte[]> ParseExtensions(
            byte[] body,
            int offset,
            int length)
        {
            Dictionary<int, byte[]> extensions =
                new Dictionary<int, byte[]>();
            int end = offset + length;

            while (offset < end)
            {
                int extensionType = TLSBinary.ReadUInt16(body, offset);
                int extensionLength = TLSBinary.ReadUInt16(body, offset + 2);
                offset += 4;
                extensions[extensionType] =
                    Slice(body, offset, extensionLength);
                offset += extensionLength;
            }

            Assert.AreEqual(end, offset);
            return extensions;
        }

        private static byte[] Slice(byte[] data, int offset, int length)
        {
            byte[] result = new byte[length];
            Buffer.BlockCopy(data, offset, result, 0, length);
            return result;
        }
    }
}
