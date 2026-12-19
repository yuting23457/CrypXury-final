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
using System.Text;
using CryptoRandomNumberGenerator = System.Security.Cryptography.RandomNumberGenerator;

namespace CrypTool.Plugins.TLS13ClientHello
{
    public sealed class TLS13ClientHelloBuildResult
    {
        public byte[] ClientHelloBytes { get; set; }
        public byte[] ClientRandom { get; set; }
        public byte[] ClientKeySharePublic { get; set; }
        public ECPrivateKeyParameters ClientEphemeralPrivateState { get; set; }
        public byte[] TranscriptHashAfterClientHello { get; set; }
        public bool HasServerName { get; set; }
        public string ServerName { get; set; }
        public TLS13NamedGroup NamedGroup { get; set; }
        public TLS13CipherSuite CipherSuite { get; set; }
        public TLS13SignatureScheme SignatureScheme { get; set; }
        public int BodyLength { get; set; }
    }

    public static class TLS13ClientHelloBuilder
    {
        public static TLS13ClientHelloBuildResult Build(string serverName)
        {
            return Build(
                serverName,
                TLS13NamedGroup.Secp256r1,
                TLS13CipherSuite.TlsAes128GcmSha256,
                TLS13SignatureScheme.EcdsaSecp256r1Sha256);
        }

        public static TLS13ClientHelloBuildResult Build(
            string serverName,
            TLS13NamedGroup namedGroup)
        {
            return Build(
                serverName,
                namedGroup,
                TLS13CipherSuite.TlsAes128GcmSha256,
                TLS13SignatureScheme.EcdsaSecp256r1Sha256);
        }

        public static TLS13ClientHelloBuildResult Build(
            string serverName,
            TLS13NamedGroup namedGroup,
            TLS13CipherSuite cipherSuite)
        {
            return Build(
                serverName,
                namedGroup,
                cipherSuite,
                TLS13SignatureScheme.EcdsaSecp256r1Sha256);
        }

        public static TLS13ClientHelloBuildResult Build(
            string serverName,
            TLS13NamedGroup namedGroup,
            TLS13CipherSuite cipherSuite,
            TLS13SignatureScheme signatureScheme)
        {
            TLS13CipherSuiteParameters suite =
                TLS13CipherSuiteInfo.GetParameters(cipherSuite);
            byte[] random = GenerateSecureRandomBytes(32);
            AsymmetricCipherKeyPair keyPair = GenerateNamedGroupKeyPair(namedGroup);
            ECPublicKeyParameters publicKey =
                (ECPublicKeyParameters)keyPair.Public;
            ECPrivateKeyParameters privateKey =
                (ECPrivateKeyParameters)keyPair.Private;
            byte[] publicPoint = publicKey.Q.GetEncoded(false);
            ValidatePublicPointEncoding(publicPoint, namedGroup);

            string normalizedServerName = NormalizeServerName(serverName);
            byte[] body = BuildClientHelloBody(
                random,
                publicPoint,
                normalizedServerName,
                namedGroup,
                suite.CodePoint,
                signatureScheme);
            byte[] handshakeMessage =
                TLSHandshakeEncoding.BuildHandshakeMessage(
                    TLS13Constants.HandshakeTypeClientHello,
                    body);

            TLS13Transcript transcript = new TLS13Transcript(
                suite.HashAlgorithm);
            transcript.AppendHandshakeMessage(handshakeMessage);

            return new TLS13ClientHelloBuildResult
            {
                ClientHelloBytes = handshakeMessage,
                ClientRandom = random,
                ClientKeySharePublic = publicPoint,
                ClientEphemeralPrivateState = privateKey,
                TranscriptHashAfterClientHello = transcript.ComputeHash(),
                HasServerName = normalizedServerName.Length > 0,
                ServerName = normalizedServerName,
                NamedGroup = namedGroup,
                CipherSuite = cipherSuite,
                SignatureScheme = signatureScheme,
                BodyLength = body.Length
            };
        }

        private static byte[] BuildClientHelloBody(
            byte[] random,
            byte[] keySharePublic,
            string serverName,
            TLS13NamedGroup namedGroup,
            int cipherSuiteCodePoint,
            TLS13SignatureScheme signatureScheme)
        {
            byte[] legacyVersion =
                TLSBinary.WriteUInt16(TLS13Constants.LegacyVersion);

            // TLS 1.3 allows an empty legacy_session_id when not using
            // middlebox compatibility mode. This is not TLS resumption.
            byte[] legacySessionId =
                TLSBinary.EncodeOpaqueVectorUInt8(new byte[0]);

            byte[] cipherSuites =
                TLSBinary.EncodeOpaqueVectorUInt16(
                    TLSBinary.WriteUInt16(
                        cipherSuiteCodePoint));

            byte[] legacyCompressionMethods =
                TLSBinary.EncodeOpaqueVectorUInt8(new byte[] { 0x00 });

            byte[] extensions =
                TLSBinary.EncodeOpaqueVectorUInt16(
                    BuildExtensions(
                        serverName,
                        keySharePublic,
                        namedGroup,
                        signatureScheme));

            return TLSBinary.Concat(
                legacyVersion,
                TLSBinary.CopyOrEmpty(random),
                legacySessionId,
                cipherSuites,
                legacyCompressionMethods,
                extensions);
        }

        private static byte[] BuildExtensions(
            string serverName,
            byte[] keySharePublic,
            TLS13NamedGroup namedGroup,
            TLS13SignatureScheme signatureScheme)
        {
            byte[] extensions = new byte[0];

            if (!string.IsNullOrEmpty(serverName))
            {
                extensions = TLSBinary.Concat(
                    extensions,
                    BuildServerNameExtension(serverName));
            }

            return TLSBinary.Concat(
                extensions,
                BuildSupportedVersionsExtension(),
                BuildSupportedGroupsExtension(namedGroup),
                BuildSignatureAlgorithmsExtension(signatureScheme),
                BuildKeyShareExtension(keySharePublic, namedGroup));
        }

        private static byte[] BuildExtension(int extensionType, byte[] data)
        {
            return TLSBinary.Concat(
                TLSBinary.WriteUInt16(extensionType),
                TLSBinary.EncodeOpaqueVectorUInt16(data));
        }

        private static byte[] BuildServerNameExtension(string serverName)
        {
            byte[] hostNameBytes = Encoding.ASCII.GetBytes(serverName);
            byte[] serverNameEntry = TLSBinary.Concat(
                new byte[] { 0x00 },
                TLSBinary.EncodeOpaqueVectorUInt16(hostNameBytes));
            byte[] serverNameList =
                TLSBinary.EncodeOpaqueVectorUInt16(serverNameEntry);

            return BuildExtension(
                TLS13Constants.ExtensionServerName,
                serverNameList);
        }

        private static byte[] BuildSupportedVersionsExtension()
        {
            byte[] versions =
                TLSBinary.EncodeOpaqueVectorUInt8(
                    TLSBinary.WriteUInt16(TLS13Constants.Version));

            return BuildExtension(
                TLS13Constants.ExtensionSupportedVersions,
                versions);
        }

        private static byte[] BuildSupportedGroupsExtension(
            TLS13NamedGroup namedGroup)
        {
            byte[] groups =
                TLSBinary.EncodeOpaqueVectorUInt16(
                    TLSBinary.WriteUInt16(
                        TLS13NamedGroupInfo.GetCodePoint(namedGroup)));

            return BuildExtension(
                TLS13Constants.ExtensionSupportedGroups,
                groups);
        }

        private static byte[] BuildSignatureAlgorithmsExtension(
            TLS13SignatureScheme signatureScheme)
        {
            TLS13SignatureSchemeParameters parameters =
                TLS13SignatureSchemeInfo.GetParameters(signatureScheme);
            byte[] algorithms =
                TLSBinary.EncodeOpaqueVectorUInt16(
                    TLSBinary.WriteUInt16(parameters.CodePoint));

            return BuildExtension(
                TLS13Constants.ExtensionSignatureAlgorithms,
                algorithms);
        }

        private static byte[] BuildKeyShareExtension(
            byte[] keySharePublic,
            TLS13NamedGroup namedGroup)
        {
            byte[] keyShareEntry = TLSBinary.Concat(
                TLSBinary.WriteUInt16(
                    TLS13NamedGroupInfo.GetCodePoint(namedGroup)),
                TLSBinary.EncodeOpaqueVectorUInt16(keySharePublic));
            byte[] clientShares =
                TLSBinary.EncodeOpaqueVectorUInt16(keyShareEntry);

            return BuildExtension(
                TLS13Constants.ExtensionKeyShare,
                clientShares);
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

        private static void ValidatePublicPointEncoding(
            byte[] publicPoint,
            TLS13NamedGroup namedGroup)
        {
            int expectedLength =
                TLS13NamedGroupInfo.GetPublicPointLength(namedGroup);
            if (publicPoint == null ||
                publicPoint.Length != expectedLength ||
                publicPoint[0] != 0x04)
            {
                throw new InvalidOperationException(
                    TLS13NamedGroupInfo.GetCurveName(namedGroup) +
                    " key_share public point must be " +
                    expectedLength +
                    " uncompressed bytes.");
            }
        }

        private static string NormalizeServerName(string serverName)
        {
            string normalized = (serverName ?? "").Trim();
            if (normalized.Length == 0)
            {
                return "";
            }

            byte[] ascii = Encoding.ASCII.GetBytes(normalized);
            if (ascii.Length != normalized.Length)
            {
                throw new ArgumentException(
                    "ServerName must contain ASCII host_name characters only.");
            }

            for (int i = 0; i < normalized.Length; i++)
            {
                if (normalized[i] > 0x7F || char.IsWhiteSpace(normalized[i]))
                {
                    throw new ArgumentException(
                        "ServerName must contain ASCII host_name characters only.");
                }
            }

            if (ascii.Length > 0xFFFF)
            {
                throw new ArgumentOutOfRangeException("serverName");
            }

            return normalized;
        }
    }
}
