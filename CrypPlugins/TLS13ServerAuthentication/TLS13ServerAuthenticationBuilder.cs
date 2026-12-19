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
using CrypTool.Plugins.PKIShared;
using CrypTool.Plugins.TLSShared;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Sec;
using Org.BouncyCastle.Asn1.X9;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;
using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text;
using BcECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using BcX509Certificate = Org.BouncyCastle.X509.X509Certificate;

namespace CrypTool.Plugins.TLS13ServerAuthentication
{
    public sealed class TLS13ServerAuthenticationResult
    {
        public byte[] EncryptedExtensionsBytes { get; set; }
        public byte[] CertificateBytes { get; set; }
        public byte[] CertificateVerifyBytes { get; set; }
        public byte[] ServerAuthenticationBytes { get; set; }
        public byte[] TranscriptHashAfterEncryptedExtensions { get; set; }
        public byte[] TranscriptHashAfterCertificate { get; set; }
        public byte[] TranscriptHashAfterCertificateVerify { get; set; }
        public byte[] CertificateVerifySignature { get; set; }
        public bool CertificateKeyPairVerified { get; set; }
        public bool CertificateVerifySignatureVerified { get; set; }
        public string ServerAuthenticationSummary { get; set; }
        public TLS13CipherSuite CipherSuite { get; set; }
        public TLS13SignatureScheme SignatureScheme { get; set; }
    }

    public static class TLS13ServerAuthenticationBuilder
    {
        private const string ServerCertificateVerifyContext =
            "TLS 1.3, server CertificateVerify";
        private const string ServerAuthOid = "1.3.6.1.5.5.7.3.1";
        private const string AnyExtendedKeyUsageOid = "2.5.29.37.0";

        public static TLS13ServerAuthenticationResult Build(
            byte[] clientHelloBytes,
            byte[] serverHelloBytes,
            string serverCertificateDerBase64,
            string serverPrivateKeyText)
        {
            return Build(
                clientHelloBytes,
                serverHelloBytes,
                serverCertificateDerBase64,
                serverPrivateKeyText,
                TLS13SignatureScheme.EcdsaSecp256r1Sha256);
        }

        public static TLS13ServerAuthenticationResult Build(
            byte[] clientHelloBytes,
            byte[] serverHelloBytes,
            string serverCertificateDerBase64,
            string serverPrivateKeyText,
            TLS13SignatureScheme signatureScheme)
        {
            ValidateHandshakeMessage(
                clientHelloBytes,
                TLS13Constants.HandshakeTypeClientHello,
                "ClientHelloBytes");
            ValidateHandshakeMessage(
                serverHelloBytes,
                TLS13Constants.HandshakeTypeServerHello,
                "ServerHelloBytes");
            TLS13CipherSuite cipherSuite =
                TLS13CipherSuiteInfo.ResolveNegotiated(
                    clientHelloBytes,
                    serverHelloBytes);
            TLS13CipherSuiteParameters suite =
                TLS13CipherSuiteInfo.GetParameters(cipherSuite);
            TLS13SignatureSchemeParameters signatureParameters =
                TLS13SignatureSchemeInfo.GetParameters(signatureScheme);
            if (!TLS13SignatureSchemeInfo.ClientHelloOffersSignatureScheme(
                    clientHelloBytes,
                    signatureParameters.CodePoint))
            {
                throw new ArgumentException(
                    "Configured server CertificateVerify signature scheme " +
                    signatureParameters.Name +
                    " was not offered by ClientHello.");
            }

            byte[] certificateDer = DecodeCertificateDer(
                serverCertificateDerBase64);
            BcX509Certificate certificate = ParseCertificate(certificateDer);
            ECPublicKeyParameters certificatePublicKey =
                ExtractCertificatePublicKey(
                    certificate,
                    signatureParameters);
            CheckCertificateUsage(certificate);
            ECPrivateKeyParameters privateKey =
                ParsePrivateKey(
                    serverPrivateKeyText,
                    signatureParameters);

            bool keyPairVerified =
                VerifyPrivateKeyMatchesCertificate(
                    privateKey,
                    certificatePublicKey);
            if (!keyPairVerified)
            {
                throw new ArgumentException(
                    "Server private key does not match the certificate public key.");
            }

            byte[] encryptedExtensions =
                BuildEncryptedExtensionsMessage();
            byte[] certificateMessage =
                BuildCertificateMessage(certificateDer);

            byte[] transcriptHashAfterEncryptedExtensions =
                ComputeTranscriptHash(
                    suite.HashAlgorithm,
                    clientHelloBytes,
                    serverHelloBytes,
                    encryptedExtensions);
            byte[] transcriptHashAfterCertificate =
                ComputeTranscriptHash(
                    suite.HashAlgorithm,
                    clientHelloBytes,
                    serverHelloBytes,
                    encryptedExtensions,
                    certificateMessage);

            byte[] signatureInput =
                BuildCertificateVerifySignatureInput(
                    transcriptHashAfterCertificate);
            byte[] signature =
                SignCertificateVerifyInput(
                    privateKey,
                    signatureInput,
                    signatureParameters.SignerAlgorithm);
            ValidateDerEcdsaSignature(signature);
            bool signatureVerified =
                VerifyCertificateVerifySignature(
                    certificatePublicKey,
                    signatureInput,
                    signature,
                    signatureParameters.SignerAlgorithm);
            if (!signatureVerified)
            {
                throw new InvalidOperationException(
                    "Generated CertificateVerify signature could not be verified with the certificate public key.");
            }

            byte[] certificateVerify =
                BuildCertificateVerifyMessage(
                    signature,
                    signatureParameters.CodePoint);
            byte[] transcriptHashAfterCertificateVerify =
                ComputeTranscriptHash(
                    suite.HashAlgorithm,
                    clientHelloBytes,
                    serverHelloBytes,
                    encryptedExtensions,
                    certificateMessage,
                    certificateVerify);
            byte[] serverAuthenticationBytes =
                TLSBinary.Concat(
                    encryptedExtensions,
                    certificateMessage,
                    certificateVerify);

            return new TLS13ServerAuthenticationResult
            {
                EncryptedExtensionsBytes = encryptedExtensions,
                CertificateBytes = certificateMessage,
                CertificateVerifyBytes = certificateVerify,
                ServerAuthenticationBytes = serverAuthenticationBytes,
                TranscriptHashAfterEncryptedExtensions =
                    transcriptHashAfterEncryptedExtensions,
                TranscriptHashAfterCertificate =
                    transcriptHashAfterCertificate,
                TranscriptHashAfterCertificateVerify =
                    transcriptHashAfterCertificateVerify,
                CertificateVerifySignature = signature,
                CertificateKeyPairVerified = keyPairVerified,
                CertificateVerifySignatureVerified = signatureVerified,
                CipherSuite = cipherSuite,
                SignatureScheme = signatureScheme,
                ServerAuthenticationSummary = BuildSummary(
                    suite,
                    signatureParameters,
                    certificate,
                    certificateDer.Length,
                    encryptedExtensions.Length,
                    certificateMessage.Length,
                    certificateVerify.Length,
                    signature.Length,
                    transcriptHashAfterEncryptedExtensions.Length,
                    transcriptHashAfterCertificate.Length,
                    transcriptHashAfterCertificateVerify.Length)
            };
        }

        internal static byte[] BuildEncryptedExtensionsMessage()
        {
            byte[] body = TLSBinary.EncodeOpaqueVectorUInt16(new byte[0]);
            return TLSHandshakeEncoding.BuildHandshakeMessage(
                TLS13Constants.HandshakeTypeEncryptedExtensions,
                body);
        }

        internal static byte[] BuildCertificateMessage(byte[] certificateDer)
        {
            byte[] certificateEntry = TLSBinary.Concat(
                TLSBinary.EncodeOpaqueVectorUInt24(certificateDer),
                TLSBinary.EncodeOpaqueVectorUInt16(new byte[0]));
            byte[] body = TLSBinary.Concat(
                TLSBinary.EncodeOpaqueVectorUInt8(new byte[0]),
                TLSBinary.EncodeOpaqueVectorUInt24(certificateEntry));

            return TLSHandshakeEncoding.BuildHandshakeMessage(
                TLS13Constants.HandshakeTypeCertificate,
                body);
        }

        internal static byte[] BuildCertificateVerifySignatureInput(
            byte[] transcriptHashAfterCertificate)
        {
            byte[] pad = new byte[64];
            for (int i = 0; i < pad.Length; i++)
            {
                pad[i] = 0x20;
            }

            return TLSBinary.Concat(
                pad,
                Encoding.ASCII.GetBytes(ServerCertificateVerifyContext),
                new byte[] { 0x00 },
                TLSBinary.CopyOrEmpty(transcriptHashAfterCertificate));
        }

        private static void ValidateHandshakeMessage(
            byte[] message,
            byte expectedType,
            string inputName)
        {
            byte actualType;
            byte[] body;
            if (!TLSHandshakeEncoding.TryParseHandshakeMessage(
                    message,
                    out actualType,
                    out body))
            {
                throw new ArgumentException(
                    inputName + " is not a complete TLS Handshake message.");
            }

            if (actualType != expectedType)
            {
                throw new ArgumentException(
                    inputName + " has an unexpected TLS Handshake type.");
            }
        }

        private static byte[] DecodeCertificateDer(string base64)
        {
            if (string.IsNullOrWhiteSpace(base64))
            {
                throw new ArgumentException(
                    "ServerCertificateDerBase64 is missing.");
            }

            try
            {
                return Convert.FromBase64String(base64.Trim());
            }
            catch (FormatException ex)
            {
                throw new ArgumentException(
                    "ServerCertificateDerBase64 is not valid Base64: " +
                    ex.Message);
            }
        }

        private static BcX509Certificate ParseCertificate(byte[] certificateDer)
        {
            try
            {
                BcX509Certificate certificate =
                    new X509CertificateParser().ReadCertificate(certificateDer);
                if (certificate == null)
                {
                    throw new ArgumentException(
                        "DER bytes did not contain an X.509 certificate.");
                }

                return certificate;
            }
            catch (ArgumentException)
            {
                throw;
            }
            catch (Exception ex)
            {
                throw new ArgumentException(
                    "Server certificate is not a valid DER X.509 certificate: " +
                    ex.Message);
            }
        }

        private static ECPublicKeyParameters ExtractCertificatePublicKey(
            BcX509Certificate certificate,
            TLS13SignatureSchemeParameters signatureParameters)
        {
            AsymmetricKeyParameter publicKey = certificate.GetPublicKey();
            ECPublicKeyParameters ecPublicKey =
                publicKey as ECPublicKeyParameters;
            if (ecPublicKey == null)
            {
                throw new ArgumentException(
                    "Server certificate public key is not ECDSA/ECDH EC.");
            }

            ValidateDomain(
                ecPublicKey.Parameters,
                signatureParameters,
                "Server certificate EC public key");
            byte[] encoded = ecPublicKey.Q.Normalize().GetEncoded(false);
            int expectedPointLength =
                1 + (2 * signatureParameters.CoordinateLength);
            if (encoded.Length != expectedPointLength || encoded[0] != 0x04)
            {
                throw new ArgumentException(
                    "Server certificate public key is not an uncompressed " +
                    signatureParameters.CurveDisplayName + " point.");
            }

            return ecPublicKey;
        }

        private static void CheckCertificateUsage(BcX509Certificate certificate)
        {
            bool[] keyUsage = certificate.GetKeyUsage();
            if (keyUsage != null &&
                keyUsage.Length > 0 &&
                !keyUsage[0])
            {
                throw new ArgumentException(
                    "Server certificate KeyUsage extension does not permit digitalSignature.");
            }

            IList<DerObjectIdentifier> extendedKeyUsage;
            try
            {
                extendedKeyUsage = certificate.GetExtendedKeyUsage();
            }
            catch (Exception ex)
            {
                throw new ArgumentException(
                    "Server certificate ExtendedKeyUsage could not be parsed: " +
                    ex.Message);
            }

            if (extendedKeyUsage == null)
            {
                return;
            }

            bool serverAuthAllowed = false;
            foreach (object usage in extendedKeyUsage)
            {
                string oid = usage == null ? "" : usage.ToString();
                if (string.Equals(oid, ServerAuthOid, StringComparison.Ordinal) ||
                    string.Equals(oid, AnyExtendedKeyUsageOid, StringComparison.Ordinal))
                {
                    serverAuthAllowed = true;
                    break;
                }
            }

            if (!serverAuthAllowed)
            {
                throw new ArgumentException(
                    "Server certificate ExtendedKeyUsage does not permit server authentication.");
            }
        }

        private static ECPrivateKeyParameters ParsePrivateKey(
            string privateKeyText,
            TLS13SignatureSchemeParameters signatureParameters)
        {
            ECParameters parameters;
            string parseMessage;
            if (!CrypXuryKeyParser.TryParseEcdsaPrivateKey(
                    privateKeyText,
                    out parameters,
                    out parseMessage))
            {
                throw new ArgumentException(
                    "ServerPrivateKeyText is not a valid CrypXury ECDSA private key: " +
                    parseMessage);
            }

            if (parameters.D == null ||
                parameters.D.Length != signatureParameters.CoordinateLength ||
                parameters.Q.X == null ||
                parameters.Q.X.Length != signatureParameters.CoordinateLength ||
                parameters.Q.Y == null ||
                parameters.Q.Y.Length != signatureParameters.CoordinateLength)
            {
                throw new ArgumentException(
                    "ServerPrivateKeyText is not a " +
                    signatureParameters.CurveDisplayName +
                    " ECDSA private key.");
            }

            ECDomainParameters domain =
                CreateDomain(signatureParameters.CurveName);
            BigInteger d = new BigInteger(1, parameters.D);
            if (d.SignValue <= 0 || d.CompareTo(domain.N) >= 0)
            {
                throw new ArgumentException(
                    "ServerPrivateKeyText contains an invalid " +
                    signatureParameters.CurveDisplayName +
                    " private scalar.");
            }

            byte[] expectedPublic = domain.G
                .Multiply(d)
                .Normalize()
                .GetEncoded(false);
            byte[] suppliedPublic = TLSBinary.Concat(
                new byte[] { 0x04 },
                parameters.Q.X,
                parameters.Q.Y);
            if (!ByteArrayEquals(expectedPublic, suppliedPublic))
            {
                throw new ArgumentException(
                    "ServerPrivateKeyText public coordinates do not match its private scalar.");
            }

            return new ECPrivateKeyParameters(d, domain);
        }

        private static bool VerifyPrivateKeyMatchesCertificate(
            ECPrivateKeyParameters privateKey,
            ECPublicKeyParameters certificatePublicKey)
        {
            byte[] expectedPublic = privateKey.Parameters.G
                .Multiply(privateKey.D)
                .Normalize()
                .GetEncoded(false);
            byte[] certificatePublic =
                certificatePublicKey.Q.Normalize().GetEncoded(false);

            return ByteArrayEquals(expectedPublic, certificatePublic);
        }

        private static byte[] SignCertificateVerifyInput(
            ECPrivateKeyParameters privateKey,
            byte[] signatureInput,
            string signerAlgorithm)
        {
            try
            {
                ISigner signer = SignerUtilities.GetSigner(signerAlgorithm);
                signer.Init(true, privateKey);
                signer.BlockUpdate(signatureInput, 0, signatureInput.Length);
                return signer.GenerateSignature();
            }
            catch (Exception ex)
            {
                throw new InvalidOperationException(
                    "CertificateVerify ECDSA signature generation failed: " +
                    ex.Message);
            }
        }

        private static bool VerifyCertificateVerifySignature(
            ECPublicKeyParameters publicKey,
            byte[] signatureInput,
            byte[] signature,
            string signerAlgorithm)
        {
            try
            {
                ISigner verifier = SignerUtilities.GetSigner(signerAlgorithm);
                verifier.Init(false, publicKey);
                verifier.BlockUpdate(signatureInput, 0, signatureInput.Length);
                return verifier.VerifySignature(signature);
            }
            catch (Exception)
            {
                return false;
            }
        }

        private static void ValidateDerEcdsaSignature(byte[] signature)
        {
            try
            {
                Asn1Sequence sequence =
                    Asn1Object.FromByteArray(signature) as Asn1Sequence;
                if (sequence == null || sequence.Count != 2)
                {
                    throw new ArgumentException(
                        "ECDSA signature is not a DER SEQUENCE of two INTEGER values.");
                }

                DerInteger r = sequence[0] as DerInteger;
                DerInteger s = sequence[1] as DerInteger;
                if (r == null ||
                    s == null ||
                    r.PositiveValue.SignValue <= 0 ||
                    s.PositiveValue.SignValue <= 0)
                {
                    throw new ArgumentException(
                        "ECDSA signature DER does not contain positive r and s values.");
                }
            }
            catch (ArgumentException)
            {
                throw;
            }
            catch (Exception ex)
            {
                throw new ArgumentException(
                    "ECDSA signature is not valid DER: " + ex.Message);
            }
        }

        private static byte[] BuildCertificateVerifyMessage(
            byte[] signature,
            int signatureSchemeCodePoint)
        {
            byte[] body = TLSBinary.Concat(
                TLSBinary.WriteUInt16(
                    signatureSchemeCodePoint),
                TLSBinary.EncodeOpaqueVectorUInt16(signature));

            return TLSHandshakeEncoding.BuildHandshakeMessage(
                TLS13Constants.HandshakeTypeCertificateVerify,
                body);
        }

        private static byte[] ComputeTranscriptHash(
            TLS13HashAlgorithm hashAlgorithm,
            params byte[][] messages)
        {
            TLS13Transcript transcript =
                new TLS13Transcript(hashAlgorithm);
            for (int i = 0; i < messages.Length; i++)
            {
                transcript.AppendHandshakeMessage(messages[i]);
            }

            return transcript.ComputeHash();
        }

        private static ECDomainParameters CreateDomain(string curveName)
        {
            X9ECParameters curve = SecNamedCurves.GetByName(curveName);
            if (curve == null)
            {
                throw new ArgumentException(
                    "Unsupported ECDSA certificate curve: " + curveName + ".");
            }

            return new ECDomainParameters(
                curve.Curve,
                curve.G,
                curve.N,
                curve.H,
                curve.GetSeed());
        }

        private static void ValidateDomain(
            ECDomainParameters domain,
            TLS13SignatureSchemeParameters signatureParameters,
            string fieldName)
        {
            ECDomainParameters expected =
                CreateDomain(signatureParameters.CurveName);
            if (domain == null ||
                !domain.N.Equals(expected.N) ||
                !domain.G.Normalize().Equals(expected.G.Normalize()))
            {
                throw new ArgumentException(
                    fieldName + " is not " +
                    signatureParameters.CurveDisplayName + ".");
            }
        }

        private static string BuildSummary(
            TLS13CipherSuiteParameters suite,
            TLS13SignatureSchemeParameters signatureParameters,
            BcX509Certificate certificate,
            int certificateDerLength,
            int encryptedExtensionsLength,
            int certificateMessageLength,
            int certificateVerifyLength,
            int signatureLength,
            int transcriptHashAfterEeLength,
            int transcriptHashAfterCertificateLength,
            int transcriptHashAfterCertificateVerifyLength)
        {
            StringBuilder builder = new StringBuilder();
            builder.AppendLine("TLS 1.3 Server Authentication");
            builder.AppendLine("Cipher suite: " + suite.Name);
            builder.AppendLine("Transcript hash: " + suite.HashName);
            builder.AppendLine();
            builder.AppendLine("1. EncryptedExtensions");
            builder.AppendLine("Extensions: empty for the first-version profile");
            builder.AppendLine("Serialized Handshake length: " + encryptedExtensionsLength + " bytes");
            builder.AppendLine("Transcript hash after EncryptedExtensions: " + transcriptHashAfterEeLength + " bytes");
            builder.AppendLine();
            builder.AppendLine("2. Certificate");
            builder.AppendLine("Subject: " + Safe(certificate.SubjectDN == null ? "" : certificate.SubjectDN.ToString()));
            builder.AppendLine("Issuer: " + Safe(certificate.IssuerDN == null ? "" : certificate.IssuerDN.ToString()));
            builder.AppendLine("Public-key algorithm: ECDSA");
            builder.AppendLine("Curve: " + signatureParameters.CurveDisplayName);
            builder.AppendLine("DER certificate length: " + certificateDerLength + " bytes");
            builder.AppendLine("certificate_request_context: empty");
            builder.AppendLine("CertificateEntry extensions: empty");
            builder.AppendLine("Certificate/private-key pairing: verified");
            builder.AppendLine("Serialized Handshake length: " + certificateMessageLength + " bytes");
            builder.AppendLine("Transcript hash after Certificate: " + transcriptHashAfterCertificateLength + " bytes");
            builder.AppendLine();
            builder.AppendLine("3. CertificateVerify");
            builder.AppendLine(
                "Signature scheme: " +
                signatureParameters.Name +
                " (0x" +
                signatureParameters.CodePoint.ToString("X4") +
                ")");
            builder.AppendLine("Context string: " + ServerCertificateVerifyContext);
            builder.AppendLine("Transcript checkpoint: ClientHello || ServerHello || EncryptedExtensions || Certificate");
            builder.AppendLine("DER signature length: " + signatureLength + " bytes");
            builder.AppendLine("Signature verification: verified with certificate public key");
            builder.AppendLine("Serialized Handshake length: " + certificateVerifyLength + " bytes");
            builder.AppendLine("Transcript hash after CertificateVerify: " + transcriptHashAfterCertificateVerifyLength + " bytes");
            builder.AppendLine();
            builder.AppendLine("Server Finished is intentionally not generated in this component.");
            builder.AppendLine("Record protection is intentionally not performed in this component.");

            return builder.ToString().TrimEnd();
        }

        private static string Safe(string value)
        {
            return string.IsNullOrWhiteSpace(value)
                ? "-"
                : value.Trim();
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
