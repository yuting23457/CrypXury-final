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
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Windows.Controls;

namespace CrypTool.Plugins.PKICSR
{
    [PluginInfo(
        "PKI CSR Generator",
        "Generate PKCS#10 certificate signing request",
        "PKICSR/userdoc.xml",
        new[] { "PKICSR/images/PKICSR.png" }
    )]

    [ComponentCategory(ComponentCategory.Protocols)]

    public class PKICSR : ICrypComponent
    {
        private readonly PKICSRSettings settings =
            new PKICSRSettings();

        [PropertyInfo(
            Direction.InputData,
            "Subject",
            "X509 Subject",
            true)]

        public string Subject { get; set; }

        [PropertyInfo(
            Direction.InputData,
            "Public Key",
            "User public key",
            true)]

        public string PublicKey { get; set; }

        [PropertyInfo(
            Direction.InputData,
            "Private Key",
            "User private key",
            true)]

        public string PrivateKey { get; set; }

        private string csr;

        [PropertyInfo(
            Direction.OutputData,
            "CSR",
            "Generated PKCS#10-inspired CSR",
            false)]

        public string CSR
        {
            get => csr;
            private set
            {
                csr = value;
                OnPropertyChanged("CSR");
            }
        }

        public void Execute()
        {
            if (string.IsNullOrWhiteSpace(Subject) ||
                string.IsNullOrWhiteSpace(PublicKey) ||
                string.IsNullOrWhiteSpace(PrivateKey))
            {
                GuiLogMessage(
                    "Missing CSR input.",
                    NotificationLevel.Error);

                return;
            }

            try
            {
                string algorithmName = GetSignatureAlgorithmName();
                string signedData = BuildSignedData(algorithmName);
                byte[] signatureBytes =
                    SignSignedData(
                        signedData,
                        algorithmName);

                CSR =
                    "-----BEGIN CERTIFICATE REQUEST-----\n" +
                    "Version: PKCS#10-inspired educational CSR\n\n" +
                    "-----BEGIN CRYPXURY CSR SIGNED DATA-----\n" +
                    signedData +
                    "-----END CRYPXURY CSR SIGNED DATA-----\n\n" +
                    "Signature:\n" +
                    Convert.ToBase64String(signatureBytes) + "\n\n" +
                    "-----END CERTIFICATE REQUEST-----";

                GuiLogMessage(
                    "CSR generated and signed successfully.",
                    NotificationLevel.Info);
            }
            catch (Exception ex)
            {
                GuiLogMessage(
                    ex.Message,
                    NotificationLevel.Error);
            }
        }

        private string BuildSignedData(string algorithmName)
        {
            return
                "Subject:\n" +
                Subject.Trim() + "\n\n" +
                "Public Key:\n" +
                PublicKey.Trim() + "\n\n" +
                "Signature Algorithm:\n" +
                algorithmName;
        }

        private string GetSignatureAlgorithmName()
        {
            switch (settings.Algorithm)
            {
                case PKICSRSettings.SignatureAlgorithm.SHA384_RSA:
                    return "SHA384withRSA";

                case PKICSRSettings.SignatureAlgorithm.SHA512_RSA:
                    return "SHA512withRSA";

                case PKICSRSettings.SignatureAlgorithm.ECDSA_SHA256:
                    return "ECDSAwithSHA256";

                case PKICSRSettings.SignatureAlgorithm.ML_DSA:
                    return "ML-DSA-PLACEHOLDER";

                default:
                    return "SHA256withRSA";
            }
        }

        private byte[] SignSignedData(
            string signedData,
            string algorithmName)
        {
            byte[] data = Encoding.UTF8.GetBytes(signedData);

            if (algorithmName.Contains("RSA"))
            {
                RSAParameters parameters =
                    ParseRsaKey(PrivateKey, true);

                using (RSA rsa = RSA.Create())
                {
                    rsa.ImportParameters(parameters);
                    return rsa.SignData(
                        data,
                        GetHashAlgorithm(algorithmName),
                        RSASignaturePadding.Pkcs1);
                }
            }

            if (algorithmName.Contains("ECDSA"))
            {
                ECParameters parameters =
                    ParseEcdsaKey(PrivateKey, true);

                using (ECDsa ecdsa = ECDsa.Create(parameters.Curve))
                {
                    ecdsa.ImportParameters(parameters);
                    return ecdsa.SignData(
                        data,
                        HashAlgorithmName.SHA256);
                }
            }

            using (SHA256 sha = SHA256.Create())
            {
                byte[] privateKeyBytes =
                    Encoding.UTF8.GetBytes(PrivateKey);
                byte[] combined =
                    new byte[data.Length + privateKeyBytes.Length];

                Buffer.BlockCopy(data, 0, combined, 0, data.Length);
                Buffer.BlockCopy(
                    privateKeyBytes,
                    0,
                    combined,
                    data.Length,
                    privateKeyBytes.Length);

                return sha.ComputeHash(combined);
            }
        }

        private HashAlgorithmName GetHashAlgorithm(string algorithmName)
        {
            if (algorithmName.StartsWith("SHA384", StringComparison.Ordinal))
            {
                return HashAlgorithmName.SHA384;
            }

            if (algorithmName.StartsWith("SHA512", StringComparison.Ordinal))
            {
                return HashAlgorithmName.SHA512;
            }

            return HashAlgorithmName.SHA256;
        }

        private RSAParameters ParseRsaKey(
            string key,
            bool requirePrivate)
        {
            Dictionary<string, string> values = ParseKeyValues(key);
            RSAParameters parameters = new RSAParameters();

            parameters.Modulus = Decode(values, "Modulus");
            parameters.Exponent = Decode(values, "Exponent");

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

        private ECParameters ParseEcdsaKey(
            string key,
            bool requirePrivate)
        {
            Dictionary<string, string> values = ParseKeyValues(key);
            ECParameters parameters = new ECParameters();

            parameters.Curve = GetCurve(values.ContainsKey("Curve")
                ? values["Curve"]
                : "P256");
            parameters.Q = new ECPoint
            {
                X = Decode(values, "QX"),
                Y = Decode(values, "QY")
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
                new Dictionary<string, string>(
                    StringComparer.OrdinalIgnoreCase);

            foreach (string rawLine in text.Replace("\r", "").Split('\n'))
            {
                string line = rawLine.Trim();
                Match match =
                    Regex.Match(line, @"^(?<key>[A-Za-z0-9]+):\s*(?<value>.*)$");

                if (match.Success)
                {
                    values[match.Groups["key"].Value] =
                        match.Groups["value"].Value.Trim();
                }
            }

            return values;
        }

        private byte[] Decode(
            Dictionary<string, string> values,
            string key)
        {
            if (!values.ContainsKey(key))
            {
                throw new InvalidOperationException(
                    "Missing key parameter: " + key);
            }

            return Convert.FromBase64String(values[key]);
        }

        public ISettings Settings => settings;

        public UserControl Presentation => null;

        public event StatusChangedEventHandler OnPluginStatusChanged;

        public event GuiLogNotificationEventHandler OnGuiLogNotificationOccured;

        public event PluginProgressChangedEventHandler OnPluginProgressChanged;

        public event PropertyChangedEventHandler PropertyChanged;

        private void OnPropertyChanged(string n)
        {
            PropertyChanged?.Invoke(
                this,
                new PropertyChangedEventArgs(n));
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

        public void Stop() { }

        public void Initialize() { }

        public void Dispose() { }

        public void PreExecution() { }

        public void PostExecution() { }
    }
}
