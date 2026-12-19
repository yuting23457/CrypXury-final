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
using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using CrypTool.Plugins.PKIShared;
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Windows.Controls;

namespace CrypTool.Plugins.PKICertificate
{
    [PluginInfo(
        "PKI Certificate (CA)",
        "Sign CSR and generate certificate",
        "PKICertificate/userdoc.xml",
        new[] { "PKICertificate/images/PKICertificate.png" }
    )]

    [ComponentCategory(ComponentCategory.Protocols)]

    public class PKICertificate : ICrypComponent
    {
        private readonly PKICertificateSettings settings =
            new PKICertificateSettings();
        private readonly PKICertificatePresentation presentation =
            new PKICertificatePresentation();

        [PropertyInfo(Direction.InputData,
            "CSR",
            "Certificate Signing Request",
            true)]
        public string CSR { get; set; }

        [PropertyInfo(Direction.InputData,
            "CA Public Key",
            "Certificate Authority public key",
            false)]
        public string CAPublicKey { get; set; }

        [PropertyInfo(Direction.InputData,
            "CA Private Key",
            "Certificate Authority private key",
            false)]
        public string CAPrivateKey { get; set; }

        [PropertyInfo(Direction.InputData,
            "Issuer",
            "Certificate Authority issuer name",
            false)]
        public string Issuer { get; set; }

        private string _certificate;
        private string _fingerprint;
        private string _status;
        private string _standardCertificateDerBase64;

        [PropertyInfo(Direction.OutputData,
            "Certificate",
            "Generated X.509-like teaching certificate",
            false)]
        public string Certificate
        {
            get => _certificate;
            private set
            {
                _certificate = value;
                OnPropertyChanged("Certificate");
            }
        }

        [PropertyInfo(Direction.OutputData,
            "Fingerprint",
            "Certificate fingerprint",
            false)]
        public string Fingerprint
        {
            get => _fingerprint;
            private set
            {
                _fingerprint = value;
                OnPropertyChanged("Fingerprint");
            }
        }

        [PropertyInfo(Direction.OutputData,
            "Status",
            "Certificate lifecycle status",
            false)]
        public string Status
        {
            get => _status;
            private set
            {
                _status = value;
                OnPropertyChanged("Status");
            }
        }

        [PropertyInfo(Direction.OutputData,
            "X.509 DER Base64",
            "Standard X.509 DER certificate encoded as Base64",
            false)]
        public string StandardCertificateDerBase64
        {
            get => _standardCertificateDerBase64;
            private set
            {
                _standardCertificateDerBase64 = value;
                OnPropertyChanged("StandardCertificateDerBase64");
            }
        }

        public void Execute()
        {
            StandardCertificateDerBase64 = "";

            if (string.IsNullOrWhiteSpace(CSR))
            {
                Certificate =
                    "===== CERTIFICATE NOT ISSUED =====\n" +
                    "Reason: Registration Authority did not provide an approved CSR.\n" +
                    "===== END CERTIFICATE NOT ISSUED =====";
                Fingerprint = "";
                Status = "NOT ISSUED";
                presentation.UpdateStatus(Status, "", "");
                return;
            }

            if (IsRaRejectedWorkflow(CSR))
            {
                string reason = ExtractLineValue(CSR, "Reason");
                if (string.IsNullOrWhiteSpace(reason))
                {
                    reason = "Registration Authority rejected the request.";
                }

                Certificate =
                    "===== CERTIFICATE NOT ISSUED =====\n" +
                    "Reason: " + reason + "\n" +
                    "===== END CERTIFICATE NOT ISSUED =====";
                Fingerprint = "";
                Status = "NOT ISSUED";
                presentation.UpdateStatus(Status, "", "");
                return;
            }

            CsrData csrData;
            string parseMessage;

            if (!TryParseCsr(CSR, out csrData, out parseMessage))
            {
                Certificate =
                    "===== CERTIFICATE ERROR =====\n" +
                    parseMessage;
                Fingerprint = "";
                Status = "CSR ERROR";
                presentation.UpdateStatus(Status, "", "");
                return;
            }

            DateTime notBefore = DateTime.UtcNow;
            DateTime notAfter = notBefore.AddDays(GetValidityDays());
            string serialNumber = GenerateSerialNumber();
            string issuerName =
                string.IsNullOrWhiteSpace(Issuer)
                    ? settings.Issuer
                    : Issuer.Trim();
            string lifecycleStatus =
                settings.Action == PKICertificateSettings.LifecycleAction.Revoke
                    ? "REVOKED"
                    : settings.Action == PKICertificateSettings.LifecycleAction.Renew
                        ? "RENEWED"
                        : "ISSUED";
            string signatureAlgorithm =
                DetectCaAlgorithm() == "ECDSA"
                    ? "ECDSAwith" + GetHashAlgorithmName()
                    : GetHashAlgorithmName() + "withRSA";

            string caPublicKey;
            byte[] signature;
            string signedData;

            if (DetectCaAlgorithm() == "ECDSA")
            {
                using (ECDsa caKey = BuildEcdsaCaKey(out caPublicKey))
                {
                    signedData =
                        BuildCertificateSignedData(
                            serialNumber,
                            lifecycleStatus,
                            issuerName,
                            csrData.Subject,
                            csrData.PublicKey,
                            caPublicKey,
                            notBefore,
                            notAfter,
                            signatureAlgorithm);
                    signature =
                        caKey.SignData(
                            Encoding.UTF8.GetBytes(signedData),
                            GetHashAlgorithm());
                }
            }
            else
            {
                using (RSA caKey = BuildRsaCaKey(out caPublicKey))
                {
                    signedData =
                        BuildCertificateSignedData(
                            serialNumber,
                            lifecycleStatus,
                            issuerName,
                            csrData.Subject,
                            csrData.PublicKey,
                            caPublicKey,
                            notBefore,
                            notAfter,
                            signatureAlgorithm);
                    signature =
                        caKey.SignData(
                            Encoding.UTF8.GetBytes(signedData),
                            GetHashAlgorithm(),
                            RSASignaturePadding.Pkcs1);
                }
            }

            Certificate =
                "===== CERTIFICATE =====\n" +
                "-----BEGIN CRYPXURY CERTIFICATE SIGNED DATA-----\n" +
                signedData + "\n" +
                "-----END CRYPXURY CERTIFICATE SIGNED DATA-----\n\n" +
                "Signature:\n" +
                Convert.ToBase64String(signature) + "\n" +
                "===== END CERTIFICATE =====";

            Fingerprint = ComputeFingerprint(Certificate);
            Status = lifecycleStatus;

            Certificate +=
                "\nFingerprint (" + GetHashAlgorithmName() + "):\n" +
                Fingerprint + "\n";

            presentation.UpdateStatus(Status, Fingerprint, serialNumber);

            TryCreateStandardX509Certificate(
                csrData.Subject,
                issuerName,
                csrData.PublicKey,
                serialNumber,
                notBefore,
                notAfter,
                DetectPublicKeyAlgorithm(csrData.PublicKey),
                DetectCaAlgorithm());
        }

        private string BuildCertificateSignedData(
            string serialNumber,
            string lifecycleStatus,
            string issuerName,
            string subject,
            string subjectPublicKey,
            string issuerPublicKey,
            DateTime notBefore,
            DateTime notAfter,
            string signatureAlgorithm)
        {
            return
                "Serial Number: " + serialNumber + "\n" +
                "Lifecycle Status: " + lifecycleStatus + "\n" +
                "Issuer: " + issuerName + "\n" +
                "Subject:\n" +
                subject.Trim() + "\n\n" +
                "Validity:\n" +
                "Not Before UTC: " + notBefore.ToString("o") + "\n" +
                "Not After UTC: " + notAfter.ToString("o") + "\n\n" +
                "Signature Algorithm: " + signatureAlgorithm + "\n" +
                "Hash Algorithm: " + GetHashAlgorithmName() + "\n" +
                "Public Key Algorithm: " + DetectPublicKeyAlgorithm(subjectPublicKey) + "\n" +
                "Key Usage: " + GetKeyUsageText() + "\n" +
                "Basic Constraints: CA=" + settings.BasicConstraintsCa + "\n\n" +
                "Subject Public Key:\n" +
                subjectPublicKey.Trim() + "\n\n" +
                "Issuer Public Key:\n" +
                issuerPublicKey.Trim();
        }

        private string DetectCaAlgorithm()
        {
            if (!string.IsNullOrWhiteSpace(CAPrivateKey) &&
                CAPrivateKey.Contains("CRYPXURY ECDSA PRIVATE KEY"))
            {
                return "ECDSA";
            }

            if (settings.SignatureAlgorithm ==
                PKICertificateSettings.CaAlgorithm.ECDSA_SHA256)
            {
                return "ECDSA";
            }

            return "RSA";
        }

        private RSA BuildRsaCaKey(out string caPublicKey)
        {
            RSA rsa = RSA.Create();

            if (!string.IsNullOrWhiteSpace(CAPrivateKey) &&
                CAPrivateKey.Contains("CRYPXURY RSA PRIVATE KEY"))
            {
                rsa.ImportParameters(ParseRsaKey(CAPrivateKey, true));
                caPublicKey =
                    string.IsNullOrWhiteSpace(CAPublicKey)
                        ? SerializeRsaKey(rsa.ExportParameters(false), false, rsa.KeySize)
                        : CAPublicKey.Trim();
                return rsa;
            }

            rsa.KeySize = 2048;
            caPublicKey =
                SerializeRsaKey(rsa.ExportParameters(false), false, 2048);
            return rsa;
        }

        private ECDsa BuildEcdsaCaKey(out string caPublicKey)
        {
            if (!string.IsNullOrWhiteSpace(CAPrivateKey) &&
                CAPrivateKey.Contains("CRYPXURY ECDSA PRIVATE KEY"))
            {
                ECParameters parameters = ParseEcdsaKey(CAPrivateKey, true);
                ECDsa ecdsa = ECDsa.Create(parameters.Curve);
                ecdsa.ImportParameters(parameters);
                caPublicKey =
                    string.IsNullOrWhiteSpace(CAPublicKey)
                        ? SerializeEcdsaKey(ecdsa.ExportParameters(false), false, "P256")
                        : CAPublicKey.Trim();
                return ecdsa;
            }

            ECDsa fallback = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            caPublicKey =
                SerializeEcdsaKey(fallback.ExportParameters(false), false, "P256");
            return fallback;
        }

        private int GetValidityDays()
        {
            switch (settings.Validity)
            {
                case PKICertificateSettings.ValidityPreset.ThirtyDays:
                    return 30;

                case PKICertificateSettings.ValidityPreset.OneYear:
                    return 365;

                case PKICertificateSettings.ValidityPreset.ThreeYears:
                    return 1095;

                default:
                    return 90;
            }
        }

        private string GetKeyUsageText()
        {
            switch (settings.KeyUsage)
            {
                case PKICertificateSettings.KeyUsagePreset.KeyEncipherment:
                    return "Key Encipherment";

                case PKICertificateSettings.KeyUsagePreset.DigitalSignatureAndKeyEncipherment:
                    return "Digital Signature, Key Encipherment";

                case PKICertificateSettings.KeyUsagePreset.CertificateSigning:
                    return "Certificate Signing";

                default:
                    return "Digital Signature";
            }
        }

        private string GetHashAlgorithmName()
        {
            switch (settings.Hash)
            {
                case PKICertificateSettings.HashAlgorithm.SHA384:
                    return "SHA384";

                case PKICertificateSettings.HashAlgorithm.SHA512:
                    return "SHA512";

                default:
                    return "SHA256";
            }
        }

        private HashAlgorithmName GetHashAlgorithm()
        {
            switch (settings.Hash)
            {
                case PKICertificateSettings.HashAlgorithm.SHA384:
                    return HashAlgorithmName.SHA384;

                case PKICertificateSettings.HashAlgorithm.SHA512:
                    return HashAlgorithmName.SHA512;

                default:
                    return HashAlgorithmName.SHA256;
            }
        }

        private string ComputeFingerprint(string certificate)
        {
            byte[] data = Encoding.UTF8.GetBytes(certificate);
            byte[] hash;

            if (settings.Hash == PKICertificateSettings.HashAlgorithm.SHA384)
            {
                using (SHA384 sha = SHA384.Create())
                {
                    hash = sha.ComputeHash(data);
                }
            }
            else if (settings.Hash == PKICertificateSettings.HashAlgorithm.SHA512)
            {
                using (SHA512 sha = SHA512.Create())
                {
                    hash = sha.ComputeHash(data);
                }
            }
            else
            {
                using (SHA256 sha = SHA256.Create())
                {
                    hash = sha.ComputeHash(data);
                }
            }

            return BitConverter.ToString(hash).Replace("-", ":");
        }

        private string DetectPublicKeyAlgorithm(string publicKey)
        {
            if (publicKey.Contains("CRYPXURY ECDSA PUBLIC KEY"))
            {
                return "ECDSA";
            }

            if (publicKey.Contains("CRYPXURY ML-DSA PUBLIC KEY"))
            {
                return "ML-DSA-PLACEHOLDER";
            }

            return "RSA";
        }

        private string GenerateSerialNumber()
        {
            byte[] serial = new byte[16];

            using (RandomNumberGenerator rng =
                RandomNumberGenerator.Create())
            {
                rng.GetBytes(serial);
            }

            serial[0] &= 0x7F;
            return BitConverter.ToString(serial).Replace("-", "");
        }

        private bool TryParseCsr(
            string csr,
            out CsrData data,
            out string message)
        {
            data = new CsrData();
            message = "CSR parsed";

            string signedData =
                ExtractSection(
                    csr,
                    "-----BEGIN CRYPXURY CSR SIGNED DATA-----",
                    "-----END CRYPXURY CSR SIGNED DATA-----");

            if (string.IsNullOrWhiteSpace(signedData))
            {
                message = "Missing CSR signed data";
                return false;
            }

            data.Subject =
                ExtractSection(signedData, "Subject:", "Public Key:");
            data.PublicKey =
                ExtractSection(signedData, "Public Key:", "Signature Algorithm:");

            if (string.IsNullOrWhiteSpace(data.Subject))
            {
                message = "CSR subject missing";
                return false;
            }

            if (string.IsNullOrWhiteSpace(data.PublicKey))
            {
                message = "CSR public key missing";
                return false;
            }

            return true;
        }

        private string ExtractSection(
            string text,
            string startMarker,
            string endMarker)
        {
            Regex regex = new Regex(
                Regex.Escape(startMarker) +
                @"\s*(?<value>.*?)\s*" +
                Regex.Escape(endMarker),
                RegexOptions.Singleline);

            Match match = regex.Match(text);

            return match.Success
                ? match.Groups["value"].Value.Trim()
                : "";
        }

        private bool IsRaRejectedWorkflow(string text)
        {
            return !string.IsNullOrWhiteSpace(text) &&
                   text.IndexOf(
                       "RA Status: REJECTED",
                       StringComparison.OrdinalIgnoreCase) >= 0;
        }

        private string ExtractLineValue(
            string text,
            string fieldName)
        {
            if (string.IsNullOrWhiteSpace(text))
            {
                return "";
            }

            Match match = Regex.Match(
                text,
                "^" + Regex.Escape(fieldName) + @":\s*(?<value>.*)$",
                RegexOptions.Multiline);

            return match.Success
                ? match.Groups["value"].Value.Trim()
                : "";
        }

        private string SerializeRsaKey(
            RSAParameters parameters,
            bool includePrivate,
            int keySize)
        {
            StringBuilder builder = new StringBuilder();

            builder.AppendLine(includePrivate
                ? "-----BEGIN CRYPXURY RSA PRIVATE KEY-----"
                : "-----BEGIN CRYPXURY RSA PUBLIC KEY-----");
            builder.AppendLine("Algorithm: RSA");
            builder.AppendLine("KeySize: " + keySize);
            AppendParameter(builder, "Modulus", parameters.Modulus);
            AppendParameter(builder, "Exponent", parameters.Exponent);
            builder.Append(includePrivate
                ? "-----END CRYPXURY RSA PRIVATE KEY-----"
                : "-----END CRYPXURY RSA PUBLIC KEY-----");

            return builder.ToString();
        }

        private RSAParameters ParseRsaKey(string key, bool requirePrivate)
        {
            Dictionary<string, string> values = ParseKeyValues(key);
            RSAParameters parameters = new RSAParameters
            {
                Modulus = Decode(values, "Modulus"),
                Exponent = Decode(values, "Exponent")
            };

            if (requirePrivate)
            {
                parameters.D = Decode(values, "D");
                parameters.P = Decode(values, "P");
                parameters.Q = Decode(values, "Q");
                parameters.DP = Decode(values, "DP");
                parameters.DQ = Decode(values, "DQ");
                parameters.InverseQ = Decode(values, "InverseQ");
            }

            return parameters;
        }

        private string SerializeEcdsaKey(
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
            builder.Append(includePrivate
                ? "-----END CRYPXURY ECDSA PRIVATE KEY-----"
                : "-----END CRYPXURY ECDSA PUBLIC KEY-----");

            return builder.ToString();
        }

        private ECParameters ParseEcdsaKey(string key, bool requirePrivate)
        {
            Dictionary<string, string> values = ParseKeyValues(key);
            ECParameters parameters = new ECParameters
            {
                Curve = GetCurve(values.ContainsKey("Curve") ? values["Curve"] : "P256"),
                Q = new ECPoint
                {
                    X = Decode(values, "QX"),
                    Y = Decode(values, "QY")
                }
            };

            if (requirePrivate)
            {
                parameters.D = Decode(values, "D");
            }

            return parameters;
        }

        private ECCurve GetCurve(string curveName)
        {
            switch ((curveName ?? "").Trim().ToUpperInvariant())
            {
                case "P384":
                    return ECCurve.NamedCurves.nistP384;

                case "P521":
                    return ECCurve.NamedCurves.nistP521;

                default:
                    return ECCurve.NamedCurves.nistP256;
            }
        }

        private Dictionary<string, string> ParseKeyValues(string text)
        {
            Dictionary<string, string> values =
                new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

            foreach (string rawLine in text.Replace("\r", "").Split('\n'))
            {
                string line = rawLine.Trim();
                Match match = Regex.Match(line, @"^(?<key>[A-Za-z0-9]+):\s*(?<value>.*)$");

                if (match.Success)
                {
                    values[match.Groups["key"].Value] =
                        match.Groups["value"].Value.Trim();
                }
            }

            return values;
        }

        private byte[] Decode(Dictionary<string, string> values, string key)
        {
            if (!values.ContainsKey(key))
            {
                throw new InvalidOperationException("Missing key parameter: " + key);
            }

            return Convert.FromBase64String(values[key]);
        }

        private void AppendParameter(
            StringBuilder builder,
            string name,
            byte[] value)
        {
            builder.AppendLine(
                name + ": " +
                Convert.ToBase64String(value ?? new byte[0]));
        }

        private void TryCreateStandardX509Certificate(
            string subject,
            string issuerName,
            string subjectPublicKey,
            string serialNumber,
            DateTime notBefore,
            DateTime notAfter,
            string subjectPublicKeyAlgorithm,
            string caAlgorithm)
        {
            try
            {
                byte[] derBytes;
                string message;
                bool created =
                    X509CertificateBuilder.TryBuildEndEntityCertificateDer(
                        subject,
                        issuerName,
                        subjectPublicKey,
                        CAPrivateKey,
                        serialNumber,
                        notBefore,
                        notAfter,
                        GetHashAlgorithmName(),
                        GetKeyUsageText(),
                        subjectPublicKeyAlgorithm,
                        caAlgorithm,
                        out derBytes,
                        out message);

                if (!created)
                {
                    StandardCertificateDerBase64 = "";
                    GuiLogMessage(
                        "Standard X.509 certificate was not created: " + message,
                        NotificationLevel.Warning);
                    return;
                }

                StandardCertificateDerBase64 =
                    Convert.ToBase64String(derBytes);
                GuiLogMessage(
                    "Standard X.509 DER certificate created successfully.",
                    NotificationLevel.Info);
            }
            catch (Exception ex)
            {
                StandardCertificateDerBase64 = "";
                GuiLogMessage(
                    "Standard X.509 certificate creation failed: " + ex.Message,
                    NotificationLevel.Warning);
            }
        }

        private void GuiLogMessage(
            string message,
            NotificationLevel level)
        {
            EventsHelper.GuiLogMessage(
                OnGuiLogNotificationOccured,
                this,
                new GuiLogEventArgs(
                    message,
                    this,
                    level));
        }

        public ISettings Settings => settings;
        public UserControl Presentation => presentation;

        public event StatusChangedEventHandler OnPluginStatusChanged;
        public event GuiLogNotificationEventHandler OnGuiLogNotificationOccured;
        public event PluginProgressChangedEventHandler OnPluginProgressChanged;
        public event PropertyChangedEventHandler PropertyChanged;

        public void Stop() { }
        public void Initialize() { }
        public void Dispose() { }
        public void PreExecution() { }
        public void PostExecution() { }

        private void OnPropertyChanged(string n)
            => PropertyChanged?.Invoke(this,
                new PropertyChangedEventArgs(n));

        private class CsrData
        {
            public string Subject { get; set; }

            public string PublicKey { get; set; }
        }
    }
}
