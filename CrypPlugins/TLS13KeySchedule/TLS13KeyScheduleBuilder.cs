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
using Org.BouncyCastle.Crypto.Agreement;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math;
using System;
using BcECPoint = Org.BouncyCastle.Math.EC.ECPoint;

namespace CrypTool.Plugins.TLS13KeySchedule
{
    public sealed class TLS13KeyScheduleResult
    {
        public byte[] ECDHESharedSecret { get; set; }
        public bool ECDHEAgreementVerified { get; set; }
        public byte[] EarlySecret { get; set; }
        public byte[] DerivedSecret { get; set; }
        public byte[] HandshakeSecret { get; set; }
        public byte[] ClientHandshakeTrafficSecret { get; set; }
        public byte[] ServerHandshakeTrafficSecret { get; set; }
        public byte[] ClientHandshakeKey { get; set; }
        public byte[] ClientHandshakeIV { get; set; }
        public byte[] ServerHandshakeKey { get; set; }
        public byte[] ServerHandshakeIV { get; set; }
        public byte[] TranscriptHashAfterServerHello { get; set; }
        public TLS13NamedGroup NamedGroup { get; set; }
        public TLS13CipherSuite CipherSuite { get; set; }
    }

    public static class TLS13KeyScheduleBuilder
    {
        public static TLS13KeyScheduleResult Build(
            ECPrivateKeyParameters clientEphemeralPrivateState,
            byte[] clientKeySharePublic,
            ECPrivateKeyParameters serverEphemeralPrivateState,
            byte[] serverKeySharePublic,
            byte[] clientHelloBytes,
            byte[] serverHelloBytes)
        {
            if (clientEphemeralPrivateState == null)
            {
                throw new ArgumentException("ClientEphemeralPrivateState is missing.");
            }

            if (serverEphemeralPrivateState == null)
            {
                throw new ArgumentException("ServerEphemeralPrivateState is missing.");
            }

            ParsedKeyShare parsedServerKeyShare =
                ExtractServerHelloKeyShare(serverHelloBytes);
            TLS13CipherSuite cipherSuite =
                TLS13CipherSuiteInfo.ResolveNegotiated(
                    clientHelloBytes,
                    serverHelloBytes);
            TLS13CipherSuiteParameters suite =
                TLS13CipherSuiteInfo.GetParameters(cipherSuite);
            TLS13NamedGroup namedGroup = parsedServerKeyShare.NamedGroup;
            byte[] parsedClientKeyShare =
                ExtractClientHelloKeyShare(clientHelloBytes, namedGroup);

            ECDomainParameters domain = CreateDomain(namedGroup);
            BcECPoint clientPoint =
                DecodeAndValidatePublicPoint(clientKeySharePublic, namedGroup);
            BcECPoint serverPoint =
                DecodeAndValidatePublicPoint(serverKeySharePublic, namedGroup);

            ValidatePrivateKeyDomain(
                clientEphemeralPrivateState,
                namedGroup,
                "client");
            ValidatePrivateKeyDomain(
                serverEphemeralPrivateState,
                namedGroup,
                "server");
            ValidatePrivateMatchesPublic(
                clientEphemeralPrivateState,
                clientKeySharePublic,
                "client");
            ValidatePrivateMatchesPublic(
                serverEphemeralPrivateState,
                serverKeySharePublic,
                "server");

            if (!ByteArrayEquals(parsedClientKeyShare, clientKeySharePublic))
            {
                throw new ArgumentException(
                    "ClientKeySharePublic does not match ClientHello key_share.");
            }

            if (!ByteArrayEquals(
                    parsedServerKeyShare.PublicPoint,
                    serverKeySharePublic))
            {
                throw new ArgumentException(
                    "ServerKeySharePublic does not match ServerHello key_share.");
            }

            byte[] clientSharedSecret = ComputeEcdheSharedSecret(
                clientEphemeralPrivateState,
                new ECPublicKeyParameters(serverPoint, domain),
                TLS13NamedGroupInfo.GetSharedSecretLength(namedGroup),
                TLS13NamedGroupInfo.GetCurveName(namedGroup));
            byte[] serverSharedSecret = ComputeEcdheSharedSecret(
                serverEphemeralPrivateState,
                new ECPublicKeyParameters(clientPoint, domain),
                TLS13NamedGroupInfo.GetSharedSecretLength(namedGroup),
                TLS13NamedGroupInfo.GetCurveName(namedGroup));

            if (!ByteArrayEquals(clientSharedSecret, serverSharedSecret))
            {
                throw new InvalidOperationException(
                    "Client and server ECDHE shared secrets do not match.");
            }

            TLS13Transcript transcript =
                new TLS13Transcript(suite.HashAlgorithm);
            transcript.AppendHandshakeMessage(clientHelloBytes);
            transcript.AppendHandshakeMessage(serverHelloBytes);
            byte[] transcriptHash = transcript.ComputeHash();

            byte[] zeroHashLength =
                new byte[suite.HashLength];
            byte[] earlySecret = TLS13Hkdf.Extract(
                zeroHashLength,
                zeroHashLength,
                suite.HashAlgorithm);
            byte[] emptyHash = TLS13Crypto.Hash(
                new byte[0],
                suite.HashAlgorithm);
            byte[] derivedSecret = TLS13Hkdf.DeriveSecret(
                earlySecret,
                "derived",
                emptyHash,
                suite.HashAlgorithm);
            byte[] handshakeSecret = TLS13Hkdf.Extract(
                derivedSecret,
                clientSharedSecret,
                suite.HashAlgorithm);
            byte[] clientHandshakeTrafficSecret = TLS13Hkdf.DeriveSecret(
                handshakeSecret,
                "c hs traffic",
                transcriptHash,
                suite.HashAlgorithm);
            byte[] serverHandshakeTrafficSecret = TLS13Hkdf.DeriveSecret(
                handshakeSecret,
                "s hs traffic",
                transcriptHash,
                suite.HashAlgorithm);

            return new TLS13KeyScheduleResult
            {
                ECDHESharedSecret = clientSharedSecret,
                ECDHEAgreementVerified = true,
                EarlySecret = earlySecret,
                DerivedSecret = derivedSecret,
                HandshakeSecret = handshakeSecret,
                ClientHandshakeTrafficSecret = clientHandshakeTrafficSecret,
                ServerHandshakeTrafficSecret = serverHandshakeTrafficSecret,
                ClientHandshakeKey = TLS13Hkdf.ExpandLabel(
                    clientHandshakeTrafficSecret,
                    "key",
                    new byte[0],
                    suite.KeyLength,
                    suite.HashAlgorithm),
                ClientHandshakeIV = TLS13Hkdf.ExpandLabel(
                    clientHandshakeTrafficSecret,
                    "iv",
                    new byte[0],
                    suite.IvLength,
                    suite.HashAlgorithm),
                ServerHandshakeKey = TLS13Hkdf.ExpandLabel(
                    serverHandshakeTrafficSecret,
                    "key",
                    new byte[0],
                    suite.KeyLength,
                    suite.HashAlgorithm),
                ServerHandshakeIV = TLS13Hkdf.ExpandLabel(
                    serverHandshakeTrafficSecret,
                    "iv",
                    new byte[0],
                    suite.IvLength,
                    suite.HashAlgorithm),
                TranscriptHashAfterServerHello = transcriptHash,
                NamedGroup = namedGroup,
                CipherSuite = cipherSuite
            };
        }

        private static ECDomainParameters CreateDomain(
            TLS13NamedGroup namedGroup)
        {
            X9ECParameters curve = SecNamedCurves.GetByName(
                TLS13NamedGroupInfo.GetCurveName(namedGroup));
            return new ECDomainParameters(
                curve.Curve,
                curve.G,
                curve.N,
                curve.H,
                curve.GetSeed());
        }

        private static void ValidatePrivateKeyDomain(
            ECPrivateKeyParameters privateKey,
            TLS13NamedGroup namedGroup,
            string peerName)
        {
            if (privateKey.Parameters == null ||
                !privateKey.Parameters.N.Equals(CreateDomain(namedGroup).N))
            {
                throw new ArgumentException(
                    peerName +
                    " private key is not a " +
                    TLS13NamedGroupInfo.GetCurveName(namedGroup) +
                    " key.");
            }
        }

        private static BcECPoint DecodeAndValidatePublicPoint(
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
                    " public key must be a " +
                    expectedLength +
                    "-byte uncompressed EC point.");
            }

            try
            {
                X9ECParameters curve = SecNamedCurves.GetByName(curveName);
                BcECPoint point = curve.Curve.DecodePoint(publicPoint).Normalize();
                if (point.IsInfinity || !point.IsValid())
                {
                    throw new ArgumentException(
                        curveName + " public key is not a valid curve point.");
                }

                return point;
            }
            catch (ArgumentException)
            {
                throw;
            }
            catch (Exception ex)
            {
                throw new ArgumentException(
                    curveName + " public key is invalid: " + ex.Message);
            }
        }

        private static void ValidatePrivateMatchesPublic(
            ECPrivateKeyParameters privateKey,
            byte[] publicPoint,
            string peerName)
        {
            byte[] expectedPublic = privateKey.Parameters.G
                .Multiply(privateKey.D)
                .Normalize()
                .GetEncoded(false);

            if (!ByteArrayEquals(expectedPublic, publicPoint))
            {
                throw new ArgumentException(
                    peerName + " private key does not match the supplied public key.");
            }
        }

        private static byte[] ComputeEcdheSharedSecret(
            ECPrivateKeyParameters privateKey,
            ECPublicKeyParameters publicKey,
            int sharedSecretLength,
            string curveName)
        {
            ECDHBasicAgreement agreement = new ECDHBasicAgreement();
            agreement.Init(privateKey);
            BigInteger value = agreement.CalculateAgreement(publicKey);
            return ToFixedUnsigned(value, sharedSecretLength, curveName);
        }

        private static byte[] ToFixedUnsigned(
            BigInteger value,
            int length,
            string curveName)
        {
            byte[] unsigned = value.ToByteArrayUnsigned();
            if (unsigned.Length > length)
            {
                throw new InvalidOperationException(
                    "ECDHE shared secret is longer than the " +
                    curveName +
                    " field size.");
            }

            byte[] result = new byte[length];
            Buffer.BlockCopy(
                unsigned,
                0,
                result,
                length - unsigned.Length,
                unsigned.Length);
            return result;
        }

        private static byte[] ExtractClientHelloKeyShare(
            byte[] clientHelloBytes,
            TLS13NamedGroup namedGroup)
        {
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
                    "ClientHelloBytes handshake type is not client_hello.");
            }

            int offset = 2 + 32;
            Require(body, offset, 1, "ClientHello legacy_session_id length");
            int sessionIdLength = body[offset];
            offset += 1 + sessionIdLength;

            Require(body, offset, 2, "ClientHello cipher_suites length");
            int cipherSuitesLength = TLSBinary.ReadUInt16(body, offset);
            offset += 2 + cipherSuitesLength;

            Require(body, offset, 1, "ClientHello compression_methods length");
            int compressionLength = body[offset];
            offset += 1 + compressionLength;

            Require(body, offset, 2, "ClientHello extensions length");
            int extensionsLength = TLSBinary.ReadUInt16(body, offset);
            offset += 2;
            Require(body, offset, extensionsLength, "ClientHello extensions");

            byte[] extensionData = FindExtension(
                body,
                offset,
                extensionsLength,
                TLS13Constants.ExtensionKeyShare,
                "ClientHello");

            Require(extensionData, 0, 2, "ClientHello key_share vector length");
            int vectorLength = TLSBinary.ReadUInt16(extensionData, 0);
            if (vectorLength != extensionData.Length - 2)
            {
                throw new ArgumentException(
                    "ClientHello key_share vector length is invalid.");
            }

            int entryOffset = 2;
            int end = extensionData.Length;
            while (entryOffset < end)
            {
                Require(extensionData, entryOffset, 4, "ClientHello KeyShareEntry");
                int group = TLSBinary.ReadUInt16(extensionData, entryOffset);
                int keyLength = TLSBinary.ReadUInt16(extensionData, entryOffset + 2);
                entryOffset += 4;
                Require(extensionData, entryOffset, keyLength, "ClientHello key_exchange");
                byte[] publicPoint = Slice(extensionData, entryOffset, keyLength);
                entryOffset += keyLength;

                if (group == TLS13NamedGroupInfo.GetCodePoint(namedGroup))
                {
                    DecodeAndValidatePublicPoint(publicPoint, namedGroup);
                    return publicPoint;
                }
            }

            throw new ArgumentException(
                "ClientHello key_share does not contain the ServerHello selected group " +
                TLS13NamedGroupInfo.GetCurveName(namedGroup) +
                ".");
        }

        private static ParsedKeyShare ExtractServerHelloKeyShare(
            byte[] serverHelloBytes)
        {
            byte handshakeType;
            byte[] body;
            if (!TLSHandshakeEncoding.TryParseHandshakeMessage(
                    serverHelloBytes,
                    out handshakeType,
                    out body))
            {
                throw new ArgumentException(
                    "ServerHelloBytes is not a complete TLS Handshake message.");
            }

            if (handshakeType != TLS13Constants.HandshakeTypeServerHello)
            {
                throw new ArgumentException(
                    "ServerHelloBytes handshake type is not server_hello.");
            }

            int offset = 2 + 32;
            Require(body, offset, 1, "ServerHello legacy_session_id_echo length");
            int sessionIdLength = body[offset];
            offset += 1 + sessionIdLength;

            Require(body, offset, 2 + 1 + 2, "ServerHello selected fields");
            offset += 2;
            offset += 1;

            int extensionsLength = TLSBinary.ReadUInt16(body, offset);
            offset += 2;
            Require(body, offset, extensionsLength, "ServerHello extensions");

            byte[] extensionData = FindExtension(
                body,
                offset,
                extensionsLength,
                TLS13Constants.ExtensionKeyShare,
                "ServerHello");

            Require(extensionData, 0, 4, "ServerHello key_share");
            int group = TLSBinary.ReadUInt16(extensionData, 0);
            int keyLength = TLSBinary.ReadUInt16(extensionData, 2);
            Require(extensionData, 4, keyLength, "ServerHello key_exchange");
            if (4 + keyLength != extensionData.Length)
            {
                throw new ArgumentException(
                    "ServerHello key_share extension has trailing bytes.");
            }

            TLS13NamedGroup namedGroup = TLS13NamedGroupInfo.FromCodePoint(group);
            byte[] publicPoint = Slice(extensionData, 4, keyLength);
            DecodeAndValidatePublicPoint(publicPoint, namedGroup);
            return new ParsedKeyShare
            {
                NamedGroup = namedGroup,
                PublicPoint = publicPoint
            };
        }

        private sealed class ParsedKeyShare
        {
            public TLS13NamedGroup NamedGroup { get; set; }
            public byte[] PublicPoint { get; set; }
        }

        private static byte[] FindExtension(
            byte[] body,
            int offset,
            int length,
            int extensionType,
            string messageName)
        {
            int end = offset + length;
            while (offset < end)
            {
                Require(body, offset, 4, messageName + " extension header");
                int type = TLSBinary.ReadUInt16(body, offset);
                int extensionLength = TLSBinary.ReadUInt16(body, offset + 2);
                offset += 4;
                Require(body, offset, extensionLength, messageName + " extension data");
                if (type == extensionType)
                {
                    return Slice(body, offset, extensionLength);
                }

                offset += extensionLength;
            }

            if (offset != end)
            {
                throw new ArgumentException(
                    messageName + " extensions block length is invalid.");
            }

            throw new ArgumentException(
                messageName + " key_share extension is missing.");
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
                    "Malformed " + fieldName + ".");
            }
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
