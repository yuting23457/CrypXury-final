/*
   Copyright CrypTool 2 Team <ct2contact@cryptool.org>

   Licensed under the Apache License, Version 2.0 (the "License");
   you may not use this file except in compliance with the License.
   You may obtain a copy of the License at

       http://www.apache.org/licenses/LICENSE-2.0

   Unless required by applicable law or agreed to in writing, software
   distributed under the License is distributed on an "AS IS" BASIS,
   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
   See the License for the specific language governing permissions and
   limitations under the License.
*/
using CrypTool.Plugins.TLSShared;
using Org.BouncyCastle.Asn1.Sec;
using Org.BouncyCastle.Asn1.X9;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;
using System;
using System.Collections.Generic;
using BcECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using CryptoRandomNumberGenerator = System.Security.Cryptography.RandomNumberGenerator;

namespace CrypTool.Plugins.TLS13ServerHello
{
    public sealed class TLS13ServerHelloBuildResult
    {
        public byte[] ServerHelloBytes { get; set; }
        public byte[] ServerRandom { get; set; }
        public byte[] LegacySessionIdEcho { get; set; }
        public byte[] ServerKeySharePublic { get; set; }
        public ECPrivateKeyParameters ServerEphemeralPrivateState { get; set; }
        public byte[] ClientKeySharePublic { get; set; }
        public byte[] TranscriptHashAfterServerHello { get; set; }
        public TLS13NamedGroup NamedGroup { get; set; }
        public TLS13CipherSuite CipherSuite { get; set; }
        public int BodyLength { get; set; }
    }

    public static class TLS13ServerHelloBuilder
    {
        public static TLS13ServerHelloBuildResult Build(byte[] clientHelloBytes)
        {
            return Build(
                clientHelloBytes,
                TLS13NamedGroup.Secp256r1,
                TLS13CipherSuite.TlsAes128GcmSha256);
        }

        public static TLS13ServerHelloBuildResult Build(
            byte[] clientHelloBytes,
            TLS13NamedGroup namedGroup)
        {
            return Build(
                clientHelloBytes,
                namedGroup,
                TLS13CipherSuite.TlsAes128GcmSha256);
        }

        public static TLS13ServerHelloBuildResult Build(
            byte[] clientHelloBytes,
            TLS13NamedGroup namedGroup,
            TLS13CipherSuite cipherSuite)
        {
            TLS13CipherSuiteParameters suite =
                TLS13CipherSuiteInfo.GetParameters(cipherSuite);
            ParsedClientHello clientHello =
                ParseAndValidateClientHello(
                    clientHelloBytes,
                    namedGroup,
                    suite.CodePoint);

            byte[] serverRandom = GenerateSecureRandomBytes(32);
            AsymmetricCipherKeyPair keyPair = GenerateNamedGroupKeyPair(namedGroup);
            ECPublicKeyParameters publicKey =
                (ECPublicKeyParameters)keyPair.Public;
            ECPrivateKeyParameters privateKey =
                (ECPrivateKeyParameters)keyPair.Private;
            byte[] serverPublicPoint = publicKey.Q.GetEncoded(false);
            ValidatePublicPoint(serverPublicPoint, namedGroup);

            byte[] body = BuildServerHelloBody(
                serverRandom,
                clientHello.LegacySessionId,
                serverPublicPoint,
                namedGroup,
                suite.CodePoint);
            byte[] serverHelloBytes =
                TLSHandshakeEncoding.BuildHandshakeMessage(
                    TLS13Constants.HandshakeTypeServerHello,
                    body);

            TLS13Transcript transcript =
                new TLS13Transcript(suite.HashAlgorithm);
            transcript.AppendHandshakeMessage(clientHelloBytes);
            transcript.AppendHandshakeMessage(serverHelloBytes);

            return new TLS13ServerHelloBuildResult
            {
                ServerHelloBytes = serverHelloBytes,
                ServerRandom = serverRandom,
                LegacySessionIdEcho = clientHello.LegacySessionId,
                ServerKeySharePublic = serverPublicPoint,
                ServerEphemeralPrivateState = privateKey,
                ClientKeySharePublic = clientHello.ClientKeySharePublic,
                TranscriptHashAfterServerHello = transcript.ComputeHash(),
                NamedGroup = namedGroup,
                CipherSuite = cipherSuite,
                BodyLength = body.Length
            };
        }

        private static byte[] BuildServerHelloBody(
            byte[] serverRandom,
            byte[] legacySessionIdEcho,
            byte[] serverKeySharePublic,
            TLS13NamedGroup namedGroup,
            int cipherSuiteCodePoint)
        {
            byte[] extensions = TLSBinary.EncodeOpaqueVectorUInt16(
                TLSBinary.Concat(
                    BuildSupportedVersionsExtension(),
                    BuildKeyShareExtension(serverKeySharePublic, namedGroup)));

            return TLSBinary.Concat(
                TLSBinary.WriteUInt16(TLS13Constants.LegacyVersion),
                TLSBinary.CopyOrEmpty(serverRandom),
                TLSBinary.EncodeOpaqueVectorUInt8(legacySessionIdEcho),
                TLSBinary.WriteUInt16(cipherSuiteCodePoint),
                new byte[] { 0x00 },
                extensions);
        }

        private static byte[] BuildSupportedVersionsExtension()
        {
            return BuildExtension(
                TLS13Constants.ExtensionSupportedVersions,
                TLSBinary.WriteUInt16(TLS13Constants.Version));
        }

        private static byte[] BuildKeyShareExtension(
            byte[] publicPoint,
            TLS13NamedGroup namedGroup)
        {
            byte[] keyShareEntry = TLSBinary.Concat(
                TLSBinary.WriteUInt16(
                    TLS13NamedGroupInfo.GetCodePoint(namedGroup)),
                TLSBinary.EncodeOpaqueVectorUInt16(publicPoint));

            return BuildExtension(
                TLS13Constants.ExtensionKeyShare,
                keyShareEntry);
        }

        private static byte[] BuildExtension(int extensionType, byte[] data)
        {
            return TLSBinary.Concat(
                TLSBinary.WriteUInt16(extensionType),
                TLSBinary.EncodeOpaqueVectorUInt16(data));
        }

        private static ParsedClientHello ParseAndValidateClientHello(
            byte[] clientHelloBytes,
            TLS13NamedGroup namedGroup,
            int cipherSuiteCodePoint)
        {
            if (clientHelloBytes == null || clientHelloBytes.Length == 0)
            {
                throw new ArgumentException("ClientHelloBytes is empty.");
            }

            byte handshakeType;
            byte[] body;
            if (!TLSHandshakeEncoding.TryParseHandshakeMessage(
                    clientHelloBytes,
                    out handshakeType,
                    out body))
            {
                throw new ArgumentException(
                    "ClientHelloBytes is not a complete TLS Handshake message.");
            }

            if (handshakeType != TLS13Constants.HandshakeTypeClientHello)
            {
                throw new ArgumentException(
                    "Handshake type is not client_hello.");
            }

            int offset = 0;
            Require(body, offset, 2 + 32 + 1, "ClientHello header");
            int legacyVersion = TLSBinary.ReadUInt16(body, offset);
            offset += 2;
            if (legacyVersion != TLS13Constants.LegacyVersion)
            {
                throw new ArgumentException(
                    "ClientHello legacy_version must be 0x0303.");
            }

            offset += 32;

            int sessionIdLength = body[offset];
            offset++;
            if (sessionIdLength > 32)
            {
                throw new ArgumentException(
                    "ClientHello legacy_session_id length exceeds 32 bytes.");
            }
            Require(body, offset, sessionIdLength, "legacy_session_id");
            byte[] legacySessionId = Slice(body, offset, sessionIdLength);
            offset += sessionIdLength;

            Require(body, offset, 2, "cipher_suites length");
            int cipherSuitesLength = TLSBinary.ReadUInt16(body, offset);
            offset += 2;
            if (cipherSuitesLength < 2 || (cipherSuitesLength % 2) != 0)
            {
                throw new ArgumentException(
                    "ClientHello cipher_suites vector length is invalid.");
            }
            Require(body, offset, cipherSuitesLength, "cipher_suites");
            bool hasRequiredCipherSuite = ContainsUInt16(
                body,
                offset,
                cipherSuitesLength,
                cipherSuiteCodePoint);
            offset += cipherSuitesLength;
            if (!hasRequiredCipherSuite)
            {
                throw new ArgumentException(
                    "ClientHello does not offer the configured server cipher suite " +
                    TLS13Constants.GetCipherSuiteName(cipherSuiteCodePoint) +
                    ".");
            }

            Require(body, offset, 1, "legacy_compression_methods length");
            int compressionMethodsLength = body[offset];
            offset++;
            if (compressionMethodsLength < 1)
            {
                throw new ArgumentException(
                    "ClientHello legacy_compression_methods is empty.");
            }
            Require(
                body,
                offset,
                compressionMethodsLength,
                "legacy_compression_methods");
            bool hasNullCompression = ContainsByte(
                body,
                offset,
                compressionMethodsLength,
                0x00);
            offset += compressionMethodsLength;
            if (!hasNullCompression)
            {
                throw new ArgumentException(
                    "ClientHello does not offer null compression.");
            }

            Require(body, offset, 2, "extensions length");
            int extensionsLength = TLSBinary.ReadUInt16(body, offset);
            offset += 2;
            if (extensionsLength < 8)
            {
                throw new ArgumentException(
                    "ClientHello extensions block is too short.");
            }
            Require(body, offset, extensionsLength, "extensions");
            if (offset + extensionsLength != body.Length)
            {
                throw new ArgumentException(
                    "ClientHello has trailing bytes after extensions.");
            }

            Dictionary<int, byte[]> extensions =
                ParseExtensions(body, offset, extensionsLength);

            if (!OffersSupportedVersion(
                    extensions,
                    TLS13Constants.Version))
            {
                throw new ArgumentException(
                    "ClientHello does not offer TLS 1.3 in supported_versions.");
            }

            if (!OffersUInt16VectorExtension(
                    extensions,
                    TLS13Constants.ExtensionSupportedGroups,
                    TLS13NamedGroupInfo.GetCodePoint(namedGroup)))
            {
                throw new ArgumentException(
                    "ClientHello does not offer the configured server named group " +
                    TLS13NamedGroupInfo.GetCurveName(namedGroup) +
                    " in supported_groups.");
            }

            byte[] clientKeySharePublic =
                ParseAndValidateClientKeyShare(extensions, namedGroup);

            return new ParsedClientHello
            {
                LegacySessionId = legacySessionId,
                ClientKeySharePublic = clientKeySharePublic
            };
        }

        private static Dictionary<int, byte[]> ParseExtensions(
            byte[] data,
            int offset,
            int length)
        {
            Dictionary<int, byte[]> result = new Dictionary<int, byte[]>();
            int end = offset + length;

            while (offset < end)
            {
                Require(data, offset, 4, "extension header");
                int extensionType = TLSBinary.ReadUInt16(data, offset);
                int extensionLength = TLSBinary.ReadUInt16(data, offset + 2);
                offset += 4;
                Require(data, offset, extensionLength, "extension data");
                result[extensionType] = Slice(data, offset, extensionLength);
                offset += extensionLength;
            }

            if (offset != end)
            {
                throw new ArgumentException(
                    "ClientHello extensions block length is invalid.");
            }

            return result;
        }

        private static bool OffersSupportedVersion(
            Dictionary<int, byte[]> extensions,
            int expectedVersion)
        {
            byte[] extensionData;
            if (!extensions.TryGetValue(
                    TLS13Constants.ExtensionSupportedVersions,
                    out extensionData))
            {
                return false;
            }

            if (extensionData.Length < 3)
            {
                return false;
            }

            int vectorLength = extensionData[0];
            if (vectorLength < 2 ||
                (vectorLength % 2) != 0 ||
                vectorLength != extensionData.Length - 1)
            {
                return false;
            }

            return ContainsUInt16(extensionData, 1, vectorLength, expectedVersion);
        }

        private static bool OffersUInt16VectorExtension(
            Dictionary<int, byte[]> extensions,
            int extensionType,
            int expectedValue)
        {
            byte[] extensionData;
            if (!extensions.TryGetValue(extensionType, out extensionData))
            {
                return false;
            }

            if (extensionData.Length < 4)
            {
                return false;
            }

            int vectorLength = TLSBinary.ReadUInt16(extensionData, 0);
            if (vectorLength < 2 ||
                (vectorLength % 2) != 0 ||
                vectorLength != extensionData.Length - 2)
            {
                return false;
            }

            return ContainsUInt16(extensionData, 2, vectorLength, expectedValue);
        }

        private static byte[] ParseAndValidateClientKeyShare(
            Dictionary<int, byte[]> extensions,
            TLS13NamedGroup namedGroup)
        {
            byte[] extensionData;
            if (!extensions.TryGetValue(
                    TLS13Constants.ExtensionKeyShare,
                    out extensionData))
            {
                throw new ArgumentException(
                    "ClientHello key_share extension is missing.");
            }

            if (extensionData.Length < 6)
            {
                throw new ArgumentException(
                    "ClientHello key_share extension is malformed.");
            }

            int vectorLength = TLSBinary.ReadUInt16(extensionData, 0);
            if (vectorLength != extensionData.Length - 2)
            {
                throw new ArgumentException(
                    "ClientHello key_share vector length is invalid.");
            }

            int offset = 2;
            int end = extensionData.Length;
            while (offset < end)
            {
                Require(extensionData, offset, 4, "KeyShareEntry header");
                int group = TLSBinary.ReadUInt16(extensionData, offset);
                int keyExchangeLength =
                    TLSBinary.ReadUInt16(extensionData, offset + 2);
                offset += 4;
                Require(
                    extensionData,
                    offset,
                    keyExchangeLength,
                    "KeyShareEntry key_exchange");

                byte[] publicPoint =
                    Slice(extensionData, offset, keyExchangeLength);
                offset += keyExchangeLength;

                if (group == TLS13NamedGroupInfo.GetCodePoint(namedGroup))
                {
                    ValidatePublicPoint(publicPoint, namedGroup);
                    return publicPoint;
                }
            }

            throw new ArgumentException(
                "ClientHello key_share does not contain the configured server named group " +
                TLS13NamedGroupInfo.GetCurveName(namedGroup) +
                "; HelloRetryRequest is not supported.");
        }

        private static void ValidatePublicPoint(
            byte[] publicPoint,
            TLS13NamedGroup namedGroup)
        {
            int expectedLength =
                TLS13NamedGroupInfo.GetPublicPointLength(namedGroup);
            string curveName = TLS13NamedGroupInfo.GetCurveName(namedGroup);
            if (publicPoint == null ||
                publicPoint.Length != expectedLength ||
                publicPoint[0] != 0x04)
            {
                throw new ArgumentException(
                    curveName +
                    " key_share must be a " +
                    expectedLength +
                    "-byte uncompressed EC point.");
            }

            try
            {
                X9ECParameters curve = SecNamedCurves.GetByName(curveName);
                BcECPoint point = curve.Curve.DecodePoint(publicPoint);
                if (point.IsInfinity || !point.IsValid())
                {
                    throw new ArgumentException(
                        curveName + " key_share public point is invalid.");
                }
            }
            catch (ArgumentException)
            {
                throw;
            }
            catch (Exception ex)
            {
                throw new ArgumentException(
                    curveName +
                    " key_share public point is invalid: " +
                    ex.Message);
            }
        }

        private static AsymmetricCipherKeyPair GenerateNamedGroupKeyPair(
            TLS13NamedGroup namedGroup)
        {
            X9ECParameters curve = SecNamedCurves.GetByName(
                TLS13NamedGroupInfo.GetCurveName(namedGroup));
            ECDomainParameters domain = new ECDomainParameters(
                curve.Curve,
                curve.G,
                curve.N,
                curve.H,
                curve.GetSeed());

            ECKeyPairGenerator generator = new ECKeyPairGenerator();
            generator.Init(new ECKeyGenerationParameters(
                domain,
                new SecureRandom()));

            return generator.GenerateKeyPair();
        }

        private static byte[] GenerateSecureRandomBytes(int length)
        {
            byte[] result = new byte[length];
            using (CryptoRandomNumberGenerator random =
                CryptoRandomNumberGenerator.Create())
            {
                random.GetBytes(result);
            }

            return result;
        }

        private static bool ContainsUInt16(
            byte[] data,
            int offset,
            int length,
            int expected)
        {
            int end = offset + length;
            for (int i = offset; i + 1 < end; i += 2)
            {
                if (TLSBinary.ReadUInt16(data, i) == expected)
                {
                    return true;
                }
            }

            return false;
        }

        private static bool ContainsByte(
            byte[] data,
            int offset,
            int length,
            byte expected)
        {
            int end = offset + length;
            for (int i = offset; i < end; i++)
            {
                if (data[i] == expected)
                {
                    return true;
                }
            }

            return false;
        }

        private static void Require(
            byte[] data,
            int offset,
            int length,
            string fieldName)
        {
            if (data == null ||
                offset < 0 ||
                length < 0 ||
                offset > data.Length - length)
            {
                throw new ArgumentException(
                    "Malformed ClientHello field: " + fieldName + ".");
            }
        }

        private static byte[] Slice(byte[] data, int offset, int length)
        {
            byte[] result = new byte[length];
            Buffer.BlockCopy(data, offset, result, 0, length);
            return result;
        }

        private sealed class ParsedClientHello
        {
            public byte[] LegacySessionId { get; set; }
            public byte[] ClientKeySharePublic { get; set; }
        }
    }
}
