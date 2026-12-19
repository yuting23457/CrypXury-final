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
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Sec;
using Org.BouncyCastle.Asn1.X9;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.X509;
using Org.BouncyCastle.Security;
using System;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;

namespace UnitTests
{
    [TestClass]
    public class TLS13ServerAuthenticationTest
    {
        [TestMethod]
        public void ServerAuthenticationBuildsEncryptedExtensionsCertificateAndCertificateVerify()
        {
            HandshakeInputs inputs = CreateRuntimeInputs();

            TLS13ServerAuthenticationResult result =
                TLS13ServerAuthenticationBuilder.Build(
                    inputs.ClientHelloBytes,
                    inputs.ServerHelloBytes,
                    inputs.CertificateDerBase64,
                    inputs.PrivateKeyText);

            AssertEncryptedExtensions(result.EncryptedExtensionsBytes);
            AssertCertificateMessage(result.CertificateBytes, inputs.CertificateDer);
            AssertCertificateVerifyMessage(result.CertificateVerifyBytes);
            AssertSignatureIsDerEcdsa(result.CertificateVerifySignature);
            Assert.IsTrue(result.CertificateKeyPairVerified);
            Assert.IsTrue(result.CertificateVerifySignatureVerified);
            CollectionAssert.AreEqual(
                TLSBinary.Concat(
                    result.EncryptedExtensionsBytes,
                    result.CertificateBytes,
                    result.CertificateVerifyBytes),
                result.ServerAuthenticationBytes);
        }

        [TestMethod]
        public void SignatureSchemeSettingsDefaultToP256AndCanSelectP384()
        {
            TLS13ClientHelloSettings clientSettings =
                (TLS13ClientHelloSettings)new TLS13ClientHello().Settings;
            TLS13ServerAuthenticationSettings authenticationSettings =
                (TLS13ServerAuthenticationSettings)
                    new TLS13ServerAuthentication().Settings;

            Assert.AreEqual(
                TLS13SignatureScheme.EcdsaSecp256r1Sha256,
                clientSettings.SignatureScheme);
            Assert.AreEqual(
                TLS13SignatureScheme.EcdsaSecp256r1Sha256,
                authenticationSettings.SignatureScheme);

            clientSettings.SignatureScheme =
                TLS13SignatureScheme.EcdsaSecp384r1Sha384;
            authenticationSettings.SignatureScheme =
                TLS13SignatureScheme.EcdsaSecp384r1Sha384;

            Assert.AreEqual(
                TLS13SignatureScheme.EcdsaSecp384r1Sha384,
                clientSettings.SignatureScheme);
            Assert.AreEqual(
                TLS13SignatureScheme.EcdsaSecp384r1Sha384,
                authenticationSettings.SignatureScheme);
        }

        [TestMethod]
        public void P384CertificateVerifyUsesAdvertisedSchemeAndDerSignature()
        {
            TLS13ClientHelloBuildResult client =
                TLS13ClientHelloBuilder.Build(
                    "example.com",
                    TLS13NamedGroup.Secp256r1,
                    TLS13CipherSuite.TlsAes128GcmSha256,
                    TLS13SignatureScheme.EcdsaSecp384r1Sha384);
            TLS13ServerHelloBuildResult server =
                TLS13ServerHelloBuilder.Build(client.ClientHelloBytes);
            Identity identity = CreateEcIdentity("P384");

            TLS13ServerAuthenticationResult result =
                TLS13ServerAuthenticationBuilder.Build(
                    client.ClientHelloBytes,
                    server.ServerHelloBytes,
                    identity.CertificateDerBase64,
                    identity.PrivateKeyText,
                    TLS13SignatureScheme.EcdsaSecp384r1Sha384);

            Assert.IsTrue(TLS13SignatureSchemeInfo.ClientHelloOffersSignatureScheme(
                client.ClientHelloBytes,
                TLS13Constants.SignatureSchemeEcdsaSecp384r1Sha384));
            Assert.AreEqual(
                TLS13SignatureScheme.EcdsaSecp384r1Sha384,
                result.SignatureScheme);
            AssertCertificateVerifyMessage(
                result.CertificateVerifyBytes,
                TLS13Constants.SignatureSchemeEcdsaSecp384r1Sha384);
            AssertSignatureIsDerEcdsa(result.CertificateVerifySignature);
            Assert.IsTrue(result.CertificateKeyPairVerified);
            Assert.IsTrue(result.CertificateVerifySignatureVerified);
            Assert.IsTrue(result.ServerAuthenticationSummary.Contains(
                "ecdsa_secp384r1_sha384"));
            Assert.IsTrue(result.ServerAuthenticationSummary.Contains("P-384"));
        }

        [TestMethod]
        public void ServerAuthenticationRejectsSchemeNotOfferedByClientHello()
        {
            HandshakeInputs inputs = CreateRuntimeInputs();
            Identity p384Identity = CreateEcIdentity("P384");

            AssertRejected(delegate
            {
                TLS13ServerAuthenticationBuilder.Build(
                    inputs.ClientHelloBytes,
                    inputs.ServerHelloBytes,
                    p384Identity.CertificateDerBase64,
                    p384Identity.PrivateKeyText,
                    TLS13SignatureScheme.EcdsaSecp384r1Sha384);
            });
        }

        [TestMethod]
        public void ServerAuthenticationRejectsCertificateCurveSchemeMismatch()
        {
            TLS13ClientHelloBuildResult p384Client =
                TLS13ClientHelloBuilder.Build(
                    "",
                    TLS13NamedGroup.Secp256r1,
                    TLS13CipherSuite.TlsAes128GcmSha256,
                    TLS13SignatureScheme.EcdsaSecp384r1Sha384);
            TLS13ServerHelloBuildResult server =
                TLS13ServerHelloBuilder.Build(p384Client.ClientHelloBytes);
            Identity p256Identity = CreateEcIdentity("P256");

            AssertRejected(delegate
            {
                TLS13ServerAuthenticationBuilder.Build(
                    p384Client.ClientHelloBytes,
                    server.ServerHelloBytes,
                    p256Identity.CertificateDerBase64,
                    p256Identity.PrivateKeyText,
                    TLS13SignatureScheme.EcdsaSecp384r1Sha384);
            });
        }

        [TestMethod]
        public void P384CertificateAndPrivateKeyMustMatch()
        {
            TLS13ClientHelloBuildResult client =
                TLS13ClientHelloBuilder.Build(
                    "",
                    TLS13NamedGroup.Secp256r1,
                    TLS13CipherSuite.TlsAes128GcmSha256,
                    TLS13SignatureScheme.EcdsaSecp384r1Sha384);
            TLS13ServerHelloBuildResult server =
                TLS13ServerHelloBuilder.Build(client.ClientHelloBytes);
            Identity certificateOwner = CreateEcIdentity("P384");
            Identity otherIdentity = CreateEcIdentity("P384");

            AssertRejected(delegate
            {
                TLS13ServerAuthenticationBuilder.Build(
                    client.ClientHelloBytes,
                    server.ServerHelloBytes,
                    certificateOwner.CertificateDerBase64,
                    otherIdentity.PrivateKeyText,
                    TLS13SignatureScheme.EcdsaSecp384r1Sha384);
            });
        }

        [TestMethod]
        public void P384ServerAuthenticationCompletesAllCipherAndEcdheCombinations()
        {
            Identity identity = CreateEcIdentity("P384");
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
                    AssertCompleteP384AuthenticationHandshake(
                        group,
                        suite,
                        identity);
                }
            }
        }

        [TestMethod]
        public void CertificateVerifySignatureInputUsesRfc8446ServerContext()
        {
            byte[] transcriptHash = Hex(
                "00112233445566778899aabbccddeeff" +
                "102132435465768798a9babbdcedfe0f");

            byte[] input =
                TLS13ServerAuthenticationBuilder
                    .BuildCertificateVerifySignatureInput(transcriptHash);

            for (int i = 0; i < 64; i++)
            {
                Assert.AreEqual(0x20, input[i]);
            }

            byte[] context =
                Encoding.ASCII.GetBytes(
                    "TLS 1.3, server CertificateVerify");
            CollectionAssert.AreEqual(context, Slice(input, 64, context.Length));
            Assert.AreEqual(0x00, input[64 + context.Length]);
            CollectionAssert.AreEqual(
                transcriptHash,
                Slice(input, 65 + context.Length, transcriptHash.Length));
            Assert.AreEqual(65 + context.Length + transcriptHash.Length, input.Length);
        }

        [TestMethod]
        public void TranscriptCheckpointsUseExactSerializedHandshakeMessages()
        {
            HandshakeInputs inputs = CreateRuntimeInputs();
            TLS13ServerAuthenticationResult result =
                TLS13ServerAuthenticationBuilder.Build(
                    inputs.ClientHelloBytes,
                    inputs.ServerHelloBytes,
                    inputs.CertificateDerBase64,
                    inputs.PrivateKeyText);

            CollectionAssert.AreEqual(
                Hash(inputs.ClientHelloBytes, inputs.ServerHelloBytes, result.EncryptedExtensionsBytes),
                result.TranscriptHashAfterEncryptedExtensions);
            CollectionAssert.AreEqual(
                Hash(inputs.ClientHelloBytes, inputs.ServerHelloBytes, result.EncryptedExtensionsBytes, result.CertificateBytes),
                result.TranscriptHashAfterCertificate);
            CollectionAssert.AreEqual(
                Hash(inputs.ClientHelloBytes, inputs.ServerHelloBytes, result.EncryptedExtensionsBytes, result.CertificateBytes, result.CertificateVerifyBytes),
                result.TranscriptHashAfterCertificateVerify);
        }

        [TestMethod]
        public void CertificateAndPrivateKeyMustMatch()
        {
            HandshakeInputs certificateOwner = CreateRuntimeInputs();
            HandshakeInputs otherIdentity = CreateRuntimeInputs();

            AssertRejected(delegate
            {
                TLS13ServerAuthenticationBuilder.Build(
                    certificateOwner.ClientHelloBytes,
                    certificateOwner.ServerHelloBytes,
                    certificateOwner.CertificateDerBase64,
                    otherIdentity.PrivateKeyText);
            });
        }

        [TestMethod]
        public void UnsupportedOrMalformedCertificateInputsAreRejected()
        {
            HandshakeInputs inputs = CreateRuntimeInputs();

            AssertRejected(delegate
            {
                TLS13ServerAuthenticationBuilder.Build(
                    inputs.ClientHelloBytes,
                    inputs.ServerHelloBytes,
                    Convert.ToBase64String(new byte[] { 0x30, 0x03, 0x02, 0x01, 0x01 }),
                    inputs.PrivateKeyText);
            });

            Identity rsaIdentity = CreateRsaIdentity();
            AssertRejected(delegate
            {
                TLS13ServerAuthenticationBuilder.Build(
                    inputs.ClientHelloBytes,
                    inputs.ServerHelloBytes,
                    rsaIdentity.CertificateDerBase64,
                    inputs.PrivateKeyText);
            });

            Identity p384Identity = CreateEcIdentity("P384");
            AssertRejected(delegate
            {
                TLS13ServerAuthenticationBuilder.Build(
                    inputs.ClientHelloBytes,
                    inputs.ServerHelloBytes,
                    p384Identity.CertificateDerBase64,
                    p384Identity.PrivateKeyText);
            });
        }

        [TestMethod]
        public void MalformedPrivateKeyAndHandshakeFramingAreRejected()
        {
            HandshakeInputs inputs = CreateRuntimeInputs();

            AssertRejected(delegate
            {
                TLS13ServerAuthenticationBuilder.Build(
                    inputs.ServerHelloBytes,
                    inputs.ServerHelloBytes,
                    inputs.CertificateDerBase64,
                    inputs.PrivateKeyText);
            });

            byte[] malformedLength = Copy(inputs.ServerHelloBytes);
            malformedLength[1] ^= 0x01;
            AssertRejected(delegate
            {
                TLS13ServerAuthenticationBuilder.Build(
                    inputs.ClientHelloBytes,
                    malformedLength,
                    inputs.CertificateDerBase64,
                    inputs.PrivateKeyText);
            });

            AssertRejected(delegate
            {
                TLS13ServerAuthenticationBuilder.Build(
                    inputs.ClientHelloBytes,
                    inputs.ServerHelloBytes,
                    inputs.CertificateDerBase64,
                    "not a CrypXury private key");
            });
        }

        [TestMethod]
        public void PluginClearsStaleOutputsAfterFailure()
        {
            HandshakeInputs inputs = CreateRuntimeInputs();
            TLS13ServerAuthentication plugin = new TLS13ServerAuthentication();
            plugin.ClientHelloBytes = inputs.ClientHelloBytes;
            plugin.ServerHelloBytes = inputs.ServerHelloBytes;
            plugin.ServerCertificateDerBase64 = inputs.CertificateDerBase64;
            plugin.ServerPrivateKeyText = inputs.PrivateKeyText;

            plugin.Execute();
            Assert.IsTrue(plugin.ServerAuthenticationBytes.Length > 0);
            Assert.IsTrue(plugin.CertificateVerifySignatureVerified);

            plugin.ServerCertificateDerBase64 = "not base64";
            plugin.Execute();

            Assert.AreEqual(0, plugin.ServerAuthenticationBytes.Length);
            Assert.AreEqual(0, plugin.EncryptedExtensionsBytes.Length);
            Assert.AreEqual(0, plugin.CertificateBytes.Length);
            Assert.AreEqual(0, plugin.CertificateVerifyBytes.Length);
            Assert.IsFalse(plugin.CertificateKeyPairVerified);
            Assert.IsFalse(plugin.CertificateVerifySignatureVerified);
        }

        [TestMethod]
        public void ServerAuthenticationDoesNotExposeFinishedOrApplicationTrafficSecrets()
        {
            PropertyInfo[] properties =
                typeof(TLS13ServerAuthentication).GetProperties();

            for (int i = 0; i < properties.Length; i++)
            {
                string name = properties[i].Name;
                Assert.IsFalse(
                    name.IndexOf("Finished", StringComparison.OrdinalIgnoreCase) >= 0);
                Assert.IsFalse(
                    name.IndexOf("ApplicationTrafficSecret", StringComparison.OrdinalIgnoreCase) >= 0);
            }
        }

        [TestMethod]
        public void Rfc8448CertificateVerifyUsesEcdsaSchemeAndDerSignatureVector()
        {
            byte[] certificateVerify = Hex(
                "0f00004b040300473045022100d7a4d34bd54f55fee1a89625678c3dd5" +
                "e5f60dac73ec940c5c7b9304a02084a90220289f595ed488b9ac689a" +
                "3d192b1a8bb38f34af7874c059c9806a1f38269353e8");

            byte type;
            byte[] body;
            Assert.IsTrue(
                TLSHandshakeEncoding.TryParseHandshakeMessage(
                    certificateVerify,
                    out type,
                    out body));
            Assert.AreEqual(TLS13Constants.HandshakeTypeCertificateVerify, type);
            Assert.AreEqual(
                TLS13Constants.SignatureSchemeEcdsaSecp256r1Sha256,
                TLSBinary.ReadUInt16(body, 0));

            int signatureLength = TLSBinary.ReadUInt16(body, 2);
            Assert.AreEqual(body.Length - 4, signatureLength);
            byte[] signature = Slice(body, 4, signatureLength);
            AssertSignatureIsDerEcdsa(signature);
        }

        [TestMethod]
        public void Rfc8448Section6ServerAuthenticationMessagesHaveExpectedWireStructure()
        {
            byte[] encryptedExtensions = Rfc8448Section6EncryptedExtensions();
            byte[] certificate = Rfc8448Section6Certificate();
            byte[] certificateVerify = Rfc8448Section6CertificateVerify();

            byte type;
            byte[] body;
            Assert.IsTrue(TLSHandshakeEncoding.TryParseHandshakeMessage(encryptedExtensions, out type, out body));
            Assert.AreEqual(TLS13Constants.HandshakeTypeEncryptedExtensions, type);
            Assert.AreEqual(0x24, body.Length);
            Assert.AreEqual(body.Length, TLSBinary.ReadUInt24(encryptedExtensions, 1));
            Assert.AreEqual(0x22, TLSBinary.ReadUInt16(body, 0));
            Assert.AreEqual(body.Length, 2 + TLSBinary.ReadUInt16(body, 0));

            Assert.IsTrue(TLSHandshakeEncoding.TryParseHandshakeMessage(certificate, out type, out body));
            Assert.AreEqual(TLS13Constants.HandshakeTypeCertificate, type);
            Assert.AreEqual(0x013b, body.Length);
            Assert.AreEqual(0x00, body[0]);
            int certificateListLength = TLSBinary.ReadUInt24(body, 1);
            Assert.AreEqual(body.Length - 4, certificateListLength);
            int certDataLength = TLSBinary.ReadUInt24(body, 4);
            byte[] certData = Slice(body, 7, certDataLength);
            Assert.AreEqual(0, TLSBinary.ReadUInt16(body, 7 + certDataLength));
            Assert.AreEqual(body.Length, 9 + certDataLength);

            ECPublicKeyParameters publicKey =
                new X509CertificateParser()
                    .ReadCertificate(certData)
                    .GetPublicKey() as ECPublicKeyParameters;
            Assert.IsNotNull(publicKey);
            X9ECParameters p256 = SecNamedCurves.GetByName("secp256r1");
            Assert.AreEqual(p256.N, publicKey.Parameters.N);
            Assert.AreEqual(65, publicKey.Q.Normalize().GetEncoded(false).Length);

            Assert.IsTrue(TLSHandshakeEncoding.TryParseHandshakeMessage(certificateVerify, out type, out body));
            Assert.AreEqual(TLS13Constants.HandshakeTypeCertificateVerify, type);
            Assert.AreEqual(0x004b, body.Length);
            Assert.AreEqual(TLS13Constants.SignatureSchemeEcdsaSecp256r1Sha256, TLSBinary.ReadUInt16(body, 0));
            int signatureLength = TLSBinary.ReadUInt16(body, 2);
            Assert.AreEqual(body.Length - 4, signatureLength);
            AssertSignatureIsDerEcdsa(Slice(body, 4, signatureLength));
        }

        [TestMethod]
        public void Rfc4754EcdsaP256Sha256VerificationVectorPassesWithBouncyCastle()
        {
            byte[] qx = Hex(
                "2442A5CC0ECD015FA3CA31DC8E2BBC70" +
                "BF42D60CBCA20085E0822CB04235E970");
            byte[] qy = Hex(
                "6FC98BD7E50211A4A27102FA3549DF79" +
                "EBCB4BF246B80945CDDFE7D509BBFD7D");
            byte[] r = Hex(
                "CB28E0999B9C7715FD0A80D8E47A7707" +
                "9716CBBF917DD72E97566EA1C066957C");
            byte[] s = Hex(
                "86FA3BB4E26CAD5BF90B7F81899256CE" +
                "7594BB1EA0C89212748BFF3B3D5B0315");
            byte[] signature = EncodeDerEcdsaSignature(r, s);

            X9ECParameters curve = SecNamedCurves.GetByName("secp256r1");
            ECDomainParameters domain =
                new ECDomainParameters(
                    curve.Curve,
                    curve.G,
                    curve.N,
                    curve.H,
                    curve.GetSeed());
            ECPublicKeyParameters publicKey =
                new ECPublicKeyParameters(
                    curve.Curve.CreatePoint(
                        new Org.BouncyCastle.Math.BigInteger(1, qx),
                        new Org.BouncyCastle.Math.BigInteger(1, qy)),
                    domain);

            ISigner verifier = SignerUtilities.GetSigner("SHA-256withECDSA");
            byte[] message = Encoding.ASCII.GetBytes("abc");
            verifier.Init(false, publicKey);
            verifier.BlockUpdate(message, 0, message.Length);

            Assert.IsTrue(verifier.VerifySignature(signature));
        }

        private static void AssertEncryptedExtensions(byte[] message)
        {
            byte type;
            byte[] body;
            Assert.IsTrue(TLSHandshakeEncoding.TryParseHandshakeMessage(message, out type, out body));
            Assert.AreEqual(TLS13Constants.HandshakeTypeEncryptedExtensions, type);
            CollectionAssert.AreEqual(new byte[] { 0x00, 0x00 }, body);
            CollectionAssert.AreEqual(
                Hex("080000020000"),
                message);
        }

        private static void AssertCertificateMessage(byte[] message, byte[] certificateDer)
        {
            byte type;
            byte[] body;
            Assert.IsTrue(TLSHandshakeEncoding.TryParseHandshakeMessage(message, out type, out body));
            Assert.AreEqual(TLS13Constants.HandshakeTypeCertificate, type);
            Assert.AreEqual(0x00, body[0]);

            int certificateListLength = TLSBinary.ReadUInt24(body, 1);
            Assert.AreEqual(body.Length - 4, certificateListLength);

            int certLength = TLSBinary.ReadUInt24(body, 4);
            Assert.AreEqual(certificateDer.Length, certLength);
            CollectionAssert.AreEqual(certificateDer, Slice(body, 7, certLength));
            Assert.AreEqual(0, TLSBinary.ReadUInt16(body, 7 + certLength));
            Assert.AreEqual(body.Length, 9 + certLength);
        }

        private static void AssertCertificateVerifyMessage(byte[] message)
        {
            AssertCertificateVerifyMessage(
                message,
                TLS13Constants.SignatureSchemeEcdsaSecp256r1Sha256);
        }

        private static void AssertCertificateVerifyMessage(
            byte[] message,
            int expectedSignatureScheme)
        {
            byte type;
            byte[] body;
            Assert.IsTrue(TLSHandshakeEncoding.TryParseHandshakeMessage(message, out type, out body));
            Assert.AreEqual(TLS13Constants.HandshakeTypeCertificateVerify, type);
            Assert.AreEqual(
                expectedSignatureScheme,
                TLSBinary.ReadUInt16(body, 0));
            int signatureLength = TLSBinary.ReadUInt16(body, 2);
            Assert.AreEqual(body.Length - 4, signatureLength);
            AssertSignatureIsDerEcdsa(Slice(body, 4, signatureLength));
        }

        private static void AssertSignatureIsDerEcdsa(byte[] signature)
        {
            Asn1Sequence sequence =
                Asn1Object.FromByteArray(signature) as Asn1Sequence;
            Assert.IsNotNull(sequence);
            Assert.AreEqual(2, sequence.Count);
            Assert.IsInstanceOfType(sequence[0], typeof(DerInteger));
            Assert.IsInstanceOfType(sequence[1], typeof(DerInteger));
            Assert.IsTrue(((DerInteger)sequence[0]).PositiveValue.SignValue > 0);
            Assert.IsTrue(((DerInteger)sequence[1]).PositiveValue.SignValue > 0);
        }

        private static void AssertRejected(Action action)
        {
            try
            {
                action();
                Assert.Fail("Unsupported Phase 5 input was accepted.");
            }
            catch (ArgumentException)
            {
            }
        }

        private static HandshakeInputs CreateRuntimeInputs()
        {
            TLS13ClientHelloBuildResult client =
                TLS13ClientHelloBuilder.Build("example.com");
            TLS13ServerHelloBuildResult server =
                TLS13ServerHelloBuilder.Build(client.ClientHelloBytes);
            Identity identity = CreateEcIdentity("P256");

            return new HandshakeInputs
            {
                ClientHelloBytes = client.ClientHelloBytes,
                ServerHelloBytes = server.ServerHelloBytes,
                CertificateDer = identity.CertificateDer,
                CertificateDerBase64 = identity.CertificateDerBase64,
                PrivateKeyText = identity.PrivateKeyText
            };
        }

        private static Identity CreateEcIdentity(string curveName)
        {
            ECCurve curve = curveName == "P384"
                ? ECCurve.NamedCurves.nistP384
                : ECCurve.NamedCurves.nistP256;

            using (ECDsa ecdsa = ECDsa.Create(curve))
            {
                ECParameters parameters = ecdsa.ExportParameters(true);
                string publicKeyText = SerializeEcdsaKey(parameters, false, curveName);
                string privateKeyText = SerializeEcdsaKey(parameters, true, curveName);
                byte[] certificateDer = BuildCertificate(
                    publicKeyText,
                    privateKeyText,
                    "ECDSA");

                return new Identity
                {
                    CertificateDer = certificateDer,
                    CertificateDerBase64 = Convert.ToBase64String(certificateDer),
                    PrivateKeyText = privateKeyText
                };
            }
        }

        private static Identity CreateRsaIdentity()
        {
            using (RSA rsa = RSA.Create())
            {
                rsa.KeySize = 2048;
                RSAParameters parameters = rsa.ExportParameters(true);
                string publicKeyText = SerializeRsaKey(parameters, false);
                string privateKeyText = SerializeRsaKey(parameters, true);
                byte[] certificateDer = BuildCertificate(
                    publicKeyText,
                    privateKeyText,
                    "RSA");

                return new Identity
                {
                    CertificateDer = certificateDer,
                    CertificateDerBase64 = Convert.ToBase64String(certificateDer),
                    PrivateKeyText = privateKeyText
                };
            }
        }

        private static byte[] BuildCertificate(
            string publicKeyText,
            string privateKeyText,
            string algorithm)
        {
            byte[] der;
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
                algorithm,
                algorithm,
                out der,
                out message);

            Assert.IsTrue(ok, message);
            return der;
        }

        private static string SerializeEcdsaKey(
            ECParameters parameters,
            bool includePrivate,
            string curveName)
        {
            StringBuilder builder = new StringBuilder();
            builder.AppendLine(includePrivate
                ? "-----BEGIN CRYPXURY ECDSA PRIVATE KEY-----"
                : "-----BEGIN CRYPXURY ECDSA PUBLIC KEY-----");
            builder.AppendLine("Algorithm: ECDSA");
            builder.AppendLine("Curve: " + curveName);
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

        private static string SerializeRsaKey(
            RSAParameters parameters,
            bool includePrivate)
        {
            StringBuilder builder = new StringBuilder();
            builder.AppendLine(includePrivate
                ? "-----BEGIN CRYPXURY RSA PRIVATE KEY-----"
                : "-----BEGIN CRYPXURY RSA PUBLIC KEY-----");
            builder.AppendLine("Algorithm: RSA");
            builder.AppendLine("KeySize: 2048");
            AppendParameter(builder, "Modulus", parameters.Modulus);
            AppendParameter(builder, "Exponent", parameters.Exponent);

            if (includePrivate)
            {
                AppendParameter(builder, "D", parameters.D);
                AppendParameter(builder, "P", parameters.P);
                AppendParameter(builder, "Q", parameters.Q);
                AppendParameter(builder, "DP", parameters.DP);
                AppendParameter(builder, "DQ", parameters.DQ);
                AppendParameter(builder, "InverseQ", parameters.InverseQ);
            }

            builder.Append(includePrivate
                ? "-----END CRYPXURY RSA PRIVATE KEY-----"
                : "-----END CRYPXURY RSA PUBLIC KEY-----");
            return builder.ToString();
        }

        private static void AppendParameter(
            StringBuilder builder,
            string name,
            byte[] value)
        {
            builder.AppendLine(name + ": " + Convert.ToBase64String(value ?? new byte[0]));
        }

        private static void AssertCompleteP384AuthenticationHandshake(
            TLS13NamedGroup namedGroup,
            TLS13CipherSuite cipherSuite,
            Identity identity)
        {
            TLS13CipherSuiteParameters suite =
                TLS13CipherSuiteInfo.GetParameters(cipherSuite);
            TLS13ClientHelloBuildResult client =
                TLS13ClientHelloBuilder.Build(
                    "example.com",
                    namedGroup,
                    cipherSuite,
                    TLS13SignatureScheme.EcdsaSecp384r1Sha384);
            TLS13ServerHelloBuildResult server =
                TLS13ServerHelloBuilder.Build(
                    client.ClientHelloBytes,
                    namedGroup,
                    cipherSuite);
            TLS13KeyScheduleResult schedule =
                TLS13KeyScheduleBuilder.Build(
                    client.ClientEphemeralPrivateState,
                    client.ClientKeySharePublic,
                    server.ServerEphemeralPrivateState,
                    server.ServerKeySharePublic,
                    client.ClientHelloBytes,
                    server.ServerHelloBytes);
            TLS13ServerAuthenticationResult authentication =
                TLS13ServerAuthenticationBuilder.Build(
                    client.ClientHelloBytes,
                    server.ServerHelloBytes,
                    identity.CertificateDerBase64,
                    identity.PrivateKeyText,
                    TLS13SignatureScheme.EcdsaSecp384r1Sha384);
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

            Assert.AreEqual(namedGroup, schedule.NamedGroup);
            Assert.AreEqual(cipherSuite, schedule.CipherSuite);
            Assert.AreEqual(
                TLS13SignatureScheme.EcdsaSecp384r1Sha384,
                authentication.SignatureScheme);
            Assert.AreEqual(
                suite.HashLength,
                authentication.TranscriptHashAfterCertificateVerify.Length);
            AssertCertificateVerifyMessage(
                authentication.CertificateVerifyBytes,
                TLS13Constants.SignatureSchemeEcdsaSecp384r1Sha384);
            Assert.IsTrue(authentication.CertificateKeyPairVerified);
            Assert.IsTrue(authentication.CertificateVerifySignatureVerified);
            Assert.IsTrue(serverFinished.ServerFinishedVerified);
            Assert.IsTrue(application.ApplicationKeyScheduleVerified);
            Assert.IsTrue(clientFinished.ClientFinishedVerified);
        }

        private static byte[] Hash(params byte[][] messages)
        {
            using (SHA256 sha256 = SHA256.Create())
            {
                return sha256.ComputeHash(TLSBinary.Concat(messages));
            }
        }

        private static byte[] Hex(string hex)
        {
            string normalized = hex.Replace(" ", "").Replace("\r", "").Replace("\n", "");
            byte[] result = new byte[normalized.Length / 2];
            for (int i = 0; i < result.Length; i++)
            {
                result[i] = Convert.ToByte(normalized.Substring(i * 2, 2), 16);
            }
            return result;
        }

        private static byte[] Rfc8448Section6EncryptedExtensions()
        {
            return Hex(
                "080000240022000a00140012001d00170018001901000101010201030104001c" +
                "0002400100000000");
        }

        private static byte[] Rfc8448Section6Certificate()
        {
            return Hex(
                "0b00013b000001370001323082012e3081d5a003020102020107300a06082a" +
                "8648ce3d04030230133111300f060355040313086563647361323536301e17" +
                "0d3136303733303031323430305a170d3236303733303031323430305a3013" +
                "3111300f0603550403130865636473613235363059301306072a8648ce3d02" +
                "0106082a8648ce3d0301070342000408d530161575f4cfe7f154ee34481800" +
                "86001e88431a79ee62ee6e2f83ef38ba61e9fb37f34e007a7df4d2f5b56d" +
                "1f04ece45d621f468406f5c3a15158948dd0a31a301830090603551d1304" +
                "023000300b0603551d0f040403020780300a06082a8648ce3d0403020348" +
                "003045022100df30fd4507f5edd22c1a6ff86db479ca693feeca3b71b3f9" +
                "ef556b2937c0594d022062e2a47250d320fea83c7e2dcb5b76a50e0200c0" +
                "9adbd13fee946e513e011d110000");
        }

        private static byte[] Rfc8448Section6CertificateVerify()
        {
            return Hex(
                "0f00004b040300473045022100d7a4d34bd54f55fee1a89625678c3dd5" +
                "e5f60dac73ec940c5c7b9304a02084a90220289f595ed488b9ac689a" +
                "3d192b1a8bb38f34af7874c059c9806a1f38269353e8");
        }

        private static byte[] EncodeDerEcdsaSignature(byte[] r, byte[] s)
        {
            Asn1EncodableVector vector = new Asn1EncodableVector();
            vector.Add(new DerInteger(new Org.BouncyCastle.Math.BigInteger(1, r)));
            vector.Add(new DerInteger(new Org.BouncyCastle.Math.BigInteger(1, s)));
            return new DerSequence(vector).GetDerEncoded();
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

        private sealed class HandshakeInputs
        {
            public byte[] ClientHelloBytes;
            public byte[] ServerHelloBytes;
            public byte[] CertificateDer;
            public string CertificateDerBase64;
            public string PrivateKeyText;
        }

        private sealed class Identity
        {
            public byte[] CertificateDer;
            public string CertificateDerBase64;
            public string PrivateKeyText;
        }
    }
}
