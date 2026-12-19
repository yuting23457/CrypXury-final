using CrypTool.Plugins.TLS13ClientHello;
using CrypTool.Plugins.TLS13ServerHello;
using CrypTool.Plugins.TLSShared;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Org.BouncyCastle.Asn1.Sec;
using Org.BouncyCastle.Asn1.X9;
using Org.BouncyCastle.Crypto.Parameters;
using System;
using System.Collections.Generic;
using System.Reflection;
using System.Security.Cryptography;
using BcECPoint = Org.BouncyCastle.Math.EC.ECPoint;

namespace UnitTests
{
    [TestClass]
    public class TLS13ServerHelloTest
    {
        [TestMethod]
        public void ServerHelloValidatesClientHelloAndBuildsRequiredWireFields()
        {
            TLS13ClientHelloBuildResult client =
                TLS13ClientHelloBuilder.Build("example.com");
            TLS13ServerHelloBuildResult server =
                TLS13ServerHelloBuilder.Build(client.ClientHelloBytes);
            ParsedClientHello parsedClient =
                ParsedClientHello.Parse(client.ClientHelloBytes);
            ParsedServerHello parsedServer =
                ParsedServerHello.Parse(server.ServerHelloBytes);

            Assert.AreEqual(TLS13Constants.HandshakeTypeServerHello, parsedServer.HandshakeType);
            Assert.AreEqual(server.BodyLength, parsedServer.BodyLength);
            Assert.AreEqual(TLS13Constants.LegacyVersion, parsedServer.LegacyVersion);
            Assert.AreEqual(32, parsedServer.Random.Length);
            CollectionAssert.AreEqual(parsedClient.LegacySessionId, parsedServer.LegacySessionIdEcho);
            Assert.AreEqual(TLS13Constants.CipherSuiteTlsAes128GcmSha256, parsedServer.CipherSuite);
            Assert.AreEqual(0x00, parsedServer.LegacyCompressionMethod);
            CollectionAssert.AreEqual(
                new byte[] { 0x03, 0x04 },
                parsedServer.Extensions[TLS13Constants.ExtensionSupportedVersions]);

            ParsedServerKeyShare keyShare =
                ParsedServerKeyShare.Parse(
                    parsedServer.Extensions[TLS13Constants.ExtensionKeyShare]);
            Assert.AreEqual(TLS13Constants.NamedGroupSecp256r1, keyShare.Group);
            Assert.AreEqual(65, keyShare.PublicPoint.Length);
            Assert.AreEqual(0x04, keyShare.PublicPoint[0]);
            CollectionAssert.AreEqual(server.ServerKeySharePublic, keyShare.PublicPoint);
            CollectionAssert.AreEqual(parsedClient.ClientKeySharePublic, server.ClientKeySharePublic);
        }

        [TestMethod]
        public void MalformedOrUnsupportedClientHelloIsRejected()
        {
            byte[] valid = TLS13ClientHelloBuilder.Build("").ClientHelloBytes;

            AssertRejected(ChangeHandshakeType(valid, TLS13Constants.HandshakeTypeServerHello));
            AssertRejected(ChangeBodyLength(valid, TLSBinary.ReadUInt24(valid, 1) + 1));
            AssertRejected(RemoveExtension(valid, TLS13Constants.ExtensionSupportedVersions));
            AssertRejected(ChangeCipherSuite(valid, 0x1302));
            AssertRejected(ChangeSupportedGroups(valid, 0x0018));
            AssertRejected(RemoveExtension(valid, TLS13Constants.ExtensionKeyShare));
            AssertRejected(CorruptClientKeySharePoint(valid));
        }

        [TestMethod]
        public void ServerPublicPointIsValidAndMatchesPrivateKey()
        {
            TLS13ClientHelloBuildResult client =
                TLS13ClientHelloBuilder.Build("");
            TLS13ServerHelloBuildResult server =
                TLS13ServerHelloBuilder.Build(client.ClientHelloBytes);

            X9ECParameters curve = SecNamedCurves.GetByName("secp256r1");
            ECDomainParameters domain = server.ServerEphemeralPrivateState.Parameters;
            BcECPoint decodedPoint = curve.Curve.DecodePoint(server.ServerKeySharePublic);
            Assert.IsFalse(decodedPoint.IsInfinity);
            Assert.IsTrue(decodedPoint.IsValid());

            byte[] expectedPublic =
                domain.G.Multiply(server.ServerEphemeralPrivateState.D)
                    .Normalize()
                    .GetEncoded(false);

            CollectionAssert.AreEqual(expectedPublic, server.ServerKeySharePublic);
        }

        [TestMethod]
        public void PluginOutputsBase64AndTranscriptHashFromCanonicalBytes()
        {
            TLS13ClientHelloBuildResult client =
                TLS13ClientHelloBuilder.Build("example.com");
            TLS13ServerHello plugin = new TLS13ServerHello();
            plugin.ClientHelloBytes = client.ClientHelloBytes;

            plugin.Execute();

            CollectionAssert.AreEqual(
                plugin.ServerHelloBytes,
                Convert.FromBase64String(plugin.ServerHelloBase64));

            byte[] expectedHash;
            using (SHA256 sha256 = SHA256.Create())
            {
                expectedHash = sha256.ComputeHash(
                    TLSBinary.Concat(
                        client.ClientHelloBytes,
                        plugin.ServerHelloBytes));
            }

            CollectionAssert.AreEqual(
                expectedHash,
                plugin.TranscriptHashAfterServerHello);
            CollectionAssert.AreEqual(
                plugin.TranscriptHashAfterServerHello,
                Convert.FromBase64String(
                    plugin.TranscriptHashAfterServerHelloBase64));
        }

        [TestMethod]
        public void ServerHelloDoesNotExposeSharedSecretOutput()
        {
            PropertyInfo[] properties =
                typeof(TLS13ServerHello).GetProperties();

            for (int i = 0; i < properties.Length; i++)
            {
                Assert.IsFalse(
                    properties[i].Name.IndexOf(
                        "SharedSecret",
                        StringComparison.OrdinalIgnoreCase) >= 0);
            }
        }

        private static void AssertRejected(byte[] clientHello)
        {
            try
            {
                TLS13ServerHelloBuilder.Build(clientHello);
                Assert.Fail("Malformed or unsupported ClientHello was accepted.");
            }
            catch (ArgumentException)
            {
            }
        }

        private static byte[] ChangeHandshakeType(byte[] message, byte type)
        {
            byte[] copy = Copy(message);
            copy[0] = type;
            return copy;
        }

        private static byte[] ChangeBodyLength(byte[] message, int bodyLength)
        {
            byte[] copy = Copy(message);
            byte[] encodedLength = TLSBinary.WriteUInt24(bodyLength);
            Buffer.BlockCopy(encodedLength, 0, copy, 1, 3);
            return copy;
        }

        private static byte[] ChangeCipherSuite(byte[] message, int cipherSuite)
        {
            byte[] body = GetBody(message);
            int offset = GetCipherSuitesOffset(body);
            byte[] replacement = TLSBinary.WriteUInt16(cipherSuite);
            Buffer.BlockCopy(replacement, 0, body, offset, 2);
            return TLSHandshakeEncoding.BuildHandshakeMessage(
                TLS13Constants.HandshakeTypeClientHello,
                body);
        }

        private static byte[] ChangeSupportedGroups(byte[] message, int group)
        {
            return ReplaceExtensionData(
                message,
                TLS13Constants.ExtensionSupportedGroups,
                TLSBinary.Concat(
                    TLSBinary.WriteUInt16(2),
                    TLSBinary.WriteUInt16(group)));
        }

        private static byte[] CorruptClientKeySharePoint(byte[] message)
        {
            byte[] body = GetBody(message);
            ExtensionInfo extension =
                FindExtension(body, TLS13Constants.ExtensionKeyShare);
            byte[] data = Slice(body, extension.DataOffset, extension.Length);
            data[6] = 0x05;

            return ReplaceExtensionData(
                message,
                TLS13Constants.ExtensionKeyShare,
                data);
        }

        private static byte[] RemoveExtension(byte[] message, int extensionType)
        {
            byte[] body = GetBody(message);
            int extensionVectorOffset = GetExtensionsDataOffset(body) - 2;
            int extensionDataOffset = extensionVectorOffset + 2;
            int extensionLength = TLSBinary.ReadUInt16(body, extensionVectorOffset);
            int extensionEnd = extensionDataOffset + extensionLength;

            List<byte> remaining = new List<byte>();
            int offset = extensionDataOffset;
            while (offset < extensionEnd)
            {
                int type = TLSBinary.ReadUInt16(body, offset);
                int length = TLSBinary.ReadUInt16(body, offset + 2);
                int totalLength = 4 + length;
                if (type != extensionType)
                {
                    remaining.AddRange(Slice(body, offset, totalLength));
                }
                offset += totalLength;
            }

            byte[] prefix = Slice(body, 0, extensionVectorOffset);
            byte[] rebuiltBody = TLSBinary.Concat(
                prefix,
                TLSBinary.EncodeOpaqueVectorUInt16(remaining.ToArray()));
            return TLSHandshakeEncoding.BuildHandshakeMessage(
                TLS13Constants.HandshakeTypeClientHello,
                rebuiltBody);
        }

        private static byte[] ReplaceExtensionData(
            byte[] message,
            int extensionType,
            byte[] replacementData)
        {
            byte[] body = GetBody(message);
            ExtensionInfo extension = FindExtension(body, extensionType);
            byte[] before = Slice(body, 0, extension.DataOffset - 2);
            byte[] after = Slice(
                body,
                extension.DataOffset + extension.Length,
                body.Length - extension.DataOffset - extension.Length);
            byte[] replacement = TLSBinary.EncodeOpaqueVectorUInt16(replacementData);
            byte[] rebuiltBody = TLSBinary.Concat(before, replacement, after);

            return TLSHandshakeEncoding.BuildHandshakeMessage(
                TLS13Constants.HandshakeTypeClientHello,
                rebuiltBody);
        }

        private static ExtensionInfo FindExtension(byte[] body, int extensionType)
        {
            int offset = GetExtensionsDataOffset(body);
            int extensionsLength = TLSBinary.ReadUInt16(body, offset - 2);
            int end = offset + extensionsLength;
            while (offset < end)
            {
                int type = TLSBinary.ReadUInt16(body, offset);
                int length = TLSBinary.ReadUInt16(body, offset + 2);
                if (type == extensionType)
                {
                    return new ExtensionInfo
                    {
                        HeaderOffset = offset,
                        DataOffset = offset + 4,
                        Length = length
                    };
                }
                offset += 4 + length;
            }

            throw new InvalidOperationException("Extension not found.");
        }

        private static int GetCipherSuitesOffset(byte[] body)
        {
            int offset = 2 + 32;
            int sessionIdLength = body[offset];
            offset += 1 + sessionIdLength;
            int cipherSuitesLength = TLSBinary.ReadUInt16(body, offset);
            Assert.AreEqual(2, cipherSuitesLength);
            return offset + 2;
        }

        private static int GetExtensionsDataOffset(byte[] body)
        {
            int offset = 2 + 32;
            int sessionIdLength = body[offset];
            offset += 1 + sessionIdLength;
            int cipherSuitesLength = TLSBinary.ReadUInt16(body, offset);
            offset += 2 + cipherSuitesLength;
            int compressionLength = body[offset];
            offset += 1 + compressionLength;
            return offset + 2;
        }

        private static byte[] GetBody(byte[] message)
        {
            byte type;
            byte[] body;
            Assert.IsTrue(
                TLSHandshakeEncoding.TryParseHandshakeMessage(
                    message,
                    out type,
                    out body));
            Assert.AreEqual(TLS13Constants.HandshakeTypeClientHello, type);
            return body;
        }

        private static byte[] Copy(byte[] value)
        {
            byte[] copy = new byte[value.Length];
            Buffer.BlockCopy(value, 0, copy, 0, value.Length);
            return copy;
        }

        private static byte[] Slice(byte[] data, int offset, int length)
        {
            byte[] result = new byte[length];
            Buffer.BlockCopy(data, offset, result, 0, length);
            return result;
        }

        private sealed class ParsedClientHello
        {
            public byte[] LegacySessionId;
            public byte[] ClientKeySharePublic;

            public static ParsedClientHello Parse(byte[] message)
            {
                byte[] body = GetBody(message);
                int offset = 2 + 32;
                int sessionIdLength = body[offset];
                offset++;
                byte[] sessionId = Slice(body, offset, sessionIdLength);
                offset += sessionIdLength;
                int cipherSuitesLength = TLSBinary.ReadUInt16(body, offset);
                offset += 2 + cipherSuitesLength;
                int compressionLength = body[offset];
                offset += 1 + compressionLength;
                int extensionsLength = TLSBinary.ReadUInt16(body, offset);
                offset += 2;
                Dictionary<int, byte[]> extensions =
                    ParseExtensions(body, offset, extensionsLength);
                ParsedClientKeyShare keyShare =
                    ParsedClientKeyShare.Parse(
                        extensions[TLS13Constants.ExtensionKeyShare]);

                return new ParsedClientHello
                {
                    LegacySessionId = sessionId,
                    ClientKeySharePublic = keyShare.PublicPoint
                };
            }
        }

        private sealed class ParsedServerHello
        {
            public byte HandshakeType;
            public int BodyLength;
            public int LegacyVersion;
            public byte[] Random;
            public byte[] LegacySessionIdEcho;
            public int CipherSuite;
            public byte LegacyCompressionMethod;
            public Dictionary<int, byte[]> Extensions;

            public static ParsedServerHello Parse(byte[] message)
            {
                byte type;
                byte[] body;
                Assert.IsTrue(
                    TLSHandshakeEncoding.TryParseHandshakeMessage(
                        message,
                        out type,
                        out body));

                int offset = 0;
                ParsedServerHello parsed = new ParsedServerHello();
                parsed.HandshakeType = type;
                parsed.BodyLength = body.Length;
                parsed.LegacyVersion = TLSBinary.ReadUInt16(body, offset);
                offset += 2;
                parsed.Random = Slice(body, offset, 32);
                offset += 32;
                int sessionIdLength = body[offset];
                offset++;
                parsed.LegacySessionIdEcho =
                    Slice(body, offset, sessionIdLength);
                offset += sessionIdLength;
                parsed.CipherSuite = TLSBinary.ReadUInt16(body, offset);
                offset += 2;
                parsed.LegacyCompressionMethod = body[offset];
                offset++;
                int extensionsLength = TLSBinary.ReadUInt16(body, offset);
                offset += 2;
                Assert.AreEqual(body.Length, offset + extensionsLength);
                parsed.Extensions =
                    ParseExtensions(body, offset, extensionsLength);

                return parsed;
            }
        }

        private sealed class ParsedClientKeyShare
        {
            public byte[] PublicPoint;

            public static ParsedClientKeyShare Parse(byte[] extensionData)
            {
                int publicLength = TLSBinary.ReadUInt16(extensionData, 4);
                return new ParsedClientKeyShare
                {
                    PublicPoint = Slice(extensionData, 6, publicLength)
                };
            }
        }

        private sealed class ParsedServerKeyShare
        {
            public int Group;
            public byte[] PublicPoint;

            public static ParsedServerKeyShare Parse(byte[] extensionData)
            {
                ParsedServerKeyShare keyShare =
                    new ParsedServerKeyShare();
                keyShare.Group = TLSBinary.ReadUInt16(extensionData, 0);
                int publicLength = TLSBinary.ReadUInt16(extensionData, 2);
                Assert.AreEqual(extensionData.Length - 4, publicLength);
                keyShare.PublicPoint = Slice(extensionData, 4, publicLength);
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

        private sealed class ExtensionInfo
        {
            public int HeaderOffset;
            public int DataOffset;
            public int Length;
        }
    }
}
