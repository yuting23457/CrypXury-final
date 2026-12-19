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
using System.Net.Mail;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Windows.Controls;

namespace CrypTool.Plugins.PKIRA
{
    [PluginInfo(
        "PKI Registration Authority",
        "Validate CSR and decide approval",
        "PKIRA/userdoc.xml",
        new[] { "PKIRA/images/PKIRA.png" }
    )]

    [ComponentCategory(ComponentCategory.Protocols)]

    public class PKIRA : ICrypComponent
    {
        private readonly PKIRASettings settings =
            new PKIRASettings();

        [PropertyInfo(
            Direction.InputData,
            "CSR",
            "Certificate Signing Request",
            true)]

        public string CSR { get; set; }

        [PropertyInfo(
            Direction.InputData,
            "Identity Result",
            "Identity verification result",
            true)]

        public string IdentityResult { get; set; }

        private string _approvedCSR;
        private string _rejectMessage;
        private string _status;
        private string _verificationLog;

        [PropertyInfo(
            Direction.OutputData,
            "Approved CSR",
            "CSR passed validation",
            false)]

        public string ApprovedCSR
        {
            get => _approvedCSR;
            private set
            {
                _approvedCSR = value;
                OnPropertyChanged("ApprovedCSR");
            }
        }

        [PropertyInfo(
            Direction.OutputData,
            "Reject Message",
            "Reason for rejection",
            false)]

        public string RejectMessage
        {
            get => _rejectMessage;
            private set
            {
                _rejectMessage = value;
                OnPropertyChanged("RejectMessage");
            }
        }

        [PropertyInfo(
            Direction.OutputData,
            "Status",
            "RA decision",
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

        [PropertyInfo(
            Direction.OutputData,
            "Verification Log",
            "Detailed RA verification steps",
            false)]

        public string VerificationLog
        {
            get => _verificationLog;
            private set
            {
                _verificationLog = value;
                OnPropertyChanged("VerificationLog");
            }
        }

        public void Execute()
        {
            ApprovedCSR = null;
            RejectMessage = "";
            Status = "";

            List<string> log = new List<string>();
            CsrData csrData;
            string parseMessage;

            if (string.IsNullOrWhiteSpace(CSR))
            {
                Status = "REJECTED";
                RejectMessage = "CSR is empty";
                AddLog(log, "CSR format validation", false, RejectMessage);
                VerificationLog = string.Join(Environment.NewLine, log);
                ApprovedCSR = BuildRejectedWorkflowMessage(RejectMessage, VerificationLog);
                return;
            }

            bool formatValid = TryParseCsr(CSR, out csrData, out parseMessage);
            AddLog(log, "CSR format validation", formatValid, parseMessage);

            if (!formatValid)
            {
                Status = "REJECTED";
                RejectMessage = parseMessage;
                VerificationLog = string.Join(Environment.NewLine, log);
                ApprovedCSR = BuildRejectedWorkflowMessage(RejectMessage, VerificationLog);
                return;
            }

            if (settings.StrictMode)
            {
                string email = GetSubjectValue(csrData.Subject, "E");
                bool emailValid = IsValidEmail(email);
                AddLog(log, "Strict email validation", emailValid, email);

                if (!emailValid)
                {
                    Status = "REJECTED";
                    RejectMessage = "Invalid email format";
                    VerificationLog = string.Join(Environment.NewLine, log);
                    ApprovedCSR = BuildRejectedWorkflowMessage(RejectMessage, VerificationLog);
                    return;
                }
            }

            if (settings.VerifySignature)
            {
                string signatureMessage;
                bool signatureValid;

                try
                {
                    signatureValid =
                        VerifyCsrSignature(csrData, out signatureMessage);
                }
                catch (Exception ex)
                {
                    signatureValid = false;
                    signatureMessage = ex.Message;
                }

                AddLog(log, "CSR signature validation", signatureValid, signatureMessage);

                if (!signatureValid)
                {
                    Status = "REJECTED";
                    RejectMessage = "CSR signature verification failed";
                    VerificationLog = string.Join(Environment.NewLine, log);
                    ApprovedCSR = BuildRejectedWorkflowMessage(RejectMessage, VerificationLog);
                    return;
                }
            }
            else
            {
                AddLog(log, "CSR signature validation", true, "Skipped by setting");
            }

            if (settings.CheckIdentity)
            {
                if (string.IsNullOrEmpty(IdentityResult) ||
                    IdentityResult == "UNVERIFIED")
                {
                    Status = "WAITING FOR IDENTITY";
                    RejectMessage = "Identity verification pending";
                    AddLog(log, "Identity validation", false, RejectMessage);
                    VerificationLog = string.Join(Environment.NewLine, log);
                    return;
                }

                bool identityValid = IdentityResult == "VALID";
                AddLog(log, "Identity validation", identityValid, IdentityResult);

                if (!identityValid)
                {
                    Status = "REJECTED";
                    RejectMessage = "Identity verification failed";
                    VerificationLog = string.Join(Environment.NewLine, log);
                    ApprovedCSR = BuildRejectedWorkflowMessage(RejectMessage, VerificationLog);
                    return;
                }
            }
            else
            {
                AddLog(log, "Identity validation", true, "Skipped by setting");
            }

            bool manualApproved = true;

            if (settings.Mode == PKIRASettings.DecisionMode.Manual)
            {
                manualApproved =
                    settings.Decision ==
                    PKIRASettings.ManualDecision.Approve;
                AddLog(log, "RA manual decision", manualApproved, settings.Decision.ToString());
            }
            else
            {
                AddLog(log, "RA automatic decision", true, "All checks passed");
            }

            if (manualApproved)
            {
                ApprovedCSR = CSR;
                RejectMessage = "";
                Status = "APPROVED";
                AddLog(log, "Final RA decision", true, Status);
            }
            else
            {
                Status = "REJECTED";
                RejectMessage = "Rejected by RA operator";
                AddLog(log, "Final RA decision", false, RejectMessage);
            }

            VerificationLog = string.Join(Environment.NewLine, log);

            if (Status == "REJECTED")
            {
                ApprovedCSR = BuildRejectedWorkflowMessage(RejectMessage, VerificationLog);
            }
        }

        private string BuildRejectedWorkflowMessage(
            string reason,
            string verificationLog)
        {
            return
                "-----BEGIN CRYPXURY PKI WORKFLOW CONTROL-----\n" +
                "RA Status: REJECTED\n" +
                "Reason: " + reason + "\n\n" +
                "Verification Log:\n" +
                verificationLog + "\n" +
                "-----END CRYPXURY PKI WORKFLOW CONTROL-----";
        }

        private void AddLog(
            List<string> log,
            string step,
            bool ok,
            string detail)
        {
            log.Add((ok ? "[OK] " : "[FAIL] ") +
                    step + " - " + detail);
        }

        private bool TryParseCsr(
            string csr,
            out CsrData data,
            out string message)
        {
            data = new CsrData();
            message = "CSR parsed";

            data.SignedData =
                ExtractSection(
                    csr,
                    "-----BEGIN CRYPXURY CSR SIGNED DATA-----",
                    "-----END CRYPXURY CSR SIGNED DATA-----");

            data.Signature =
                ExtractSection(
                    csr,
                    "Signature:",
                    "-----END CERTIFICATE REQUEST-----");

            if (string.IsNullOrWhiteSpace(data.SignedData))
            {
                message = "Missing signed data section";
                return false;
            }

            if (string.IsNullOrWhiteSpace(data.Signature))
            {
                message = "Missing signature section";
                return false;
            }

            data.Subject =
                ExtractSection(data.SignedData, "Subject:", "Public Key:");
            data.PublicKey =
                ExtractSection(data.SignedData, "Public Key:", "Signature Algorithm:");
            data.SignatureAlgorithm =
                ExtractFromMarkerToEnd(data.SignedData, "Signature Algorithm:");

            if (string.IsNullOrWhiteSpace(data.Subject))
            {
                message = "Missing subject";
                return false;
            }

            if (string.IsNullOrWhiteSpace(data.PublicKey))
            {
                message = "Missing public key";
                return false;
            }

            if (string.IsNullOrWhiteSpace(data.SignatureAlgorithm))
            {
                message = "Missing signature algorithm";
                return false;
            }

            return true;
        }

        private bool VerifyCsrSignature(
            CsrData csrData,
            out string message)
        {
            byte[] signedData =
                Encoding.UTF8.GetBytes(csrData.SignedData);
            byte[] signature =
                Convert.FromBase64String(csrData.Signature.Trim());

            if (csrData.SignatureAlgorithm.Contains("RSA"))
            {
                RSAParameters parameters =
                    ParseRsaKey(csrData.PublicKey, false);

                using (RSA rsa = RSA.Create())
                {
                    rsa.ImportParameters(parameters);
                    bool valid = rsa.VerifyData(
                        signedData,
                        signature,
                        GetHashAlgorithm(csrData.SignatureAlgorithm),
                        RSASignaturePadding.Pkcs1);

                    message = valid
                        ? "RSA signature is valid"
                        : "RSA signature is invalid";
                    return valid;
                }
            }

            if (csrData.SignatureAlgorithm.Contains("ECDSA"))
            {
                ECParameters parameters =
                    ParseEcdsaKey(csrData.PublicKey, false);

                using (ECDsa ecdsa = ECDsa.Create(parameters.Curve))
                {
                    ecdsa.ImportParameters(parameters);
                    bool valid = ecdsa.VerifyData(
                        signedData,
                        signature,
                        HashAlgorithmName.SHA256);

                    message = valid
                        ? "ECDSA signature is valid"
                        : "ECDSA signature is invalid";
                    return valid;
                }
            }

            message =
                "ML-DSA is a teaching placeholder; cryptographic verification requires an integrated ML-DSA library";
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

        private string ExtractFromMarkerToEnd(
            string text,
            string marker)
        {
            int index =
                text.IndexOf(marker, StringComparison.Ordinal);

            if (index < 0)
            {
                return "";
            }

            return text.Substring(index + marker.Length).Trim();
        }

        private string GetSubjectValue(
            string subject,
            string key)
        {
            foreach (string rawLine in subject.Replace("\r", "").Split('\n'))
            {
                string line = rawLine.Trim();

                if (line.StartsWith(key + "=", StringComparison.OrdinalIgnoreCase))
                {
                    return line.Substring(key.Length + 1).Trim();
                }
            }

            return "";
        }

        private bool IsValidEmail(string email)
        {
            try
            {
                MailAddress address = new MailAddress(email);
                return address.Address == email;
            }
            catch
            {
                return false;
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

        public void Stop() { }

        public void Initialize() { }

        public void Dispose() { }

        public void PreExecution() { }

        public void PostExecution() { }

        private void OnPropertyChanged(string n)
        {
            PropertyChanged?.Invoke(
                this,
                new PropertyChangedEventArgs(n));
        }

        private class CsrData
        {
            public string SignedData { get; set; }

            public string Subject { get; set; }

            public string PublicKey { get; set; }

            public string SignatureAlgorithm { get; set; }

            public string Signature { get; set; }
        }
    }
}
