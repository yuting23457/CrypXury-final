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
using System.Text.RegularExpressions;
using System.Threading;
using System.Windows.Controls;

namespace CrypTool.Plugins.PKIIdentityVisualizer
{
    [PluginInfo(
        "PKI Identity Visualizer",
        "Visualize identity verification process",
        "PKIIdentityVisualizer/userdoc.xml",
        new[] { "PKIIdentityVisualizer/images/icon.png" }
    )]

    [ComponentCategory(ComponentCategory.Protocols)]

    public class PKIIdentityVisualizer : ICrypComponent
    {
        private readonly PKIIdentityVisualizerSettings settings =
            new PKIIdentityVisualizerSettings();

        private readonly PKIIdentityVisualizerPresentation presentation;

        private string identityResult = "UNVERIFIED";
        private string verificationLog = "Waiting...";
        private string automaticIdentityResult = "UNVERIFIED";
        private string manualIdentityDecision = "";
        private int verificationGeneration;
        private readonly object resultLock = new object();

        public PKIIdentityVisualizer()
        {
            presentation =
                new PKIIdentityVisualizerPresentation(this);

            settings.PropertyChanged += SettingsPropertyChanged;
        }

        //====================================================
        // INPUT
        //====================================================

        [PropertyInfo(
            Direction.InputData,
            "CSR",
            "Certificate Signing Request",
            true)]

        public string CSR { get; set; }

        //====================================================
        // OUTPUTS
        //====================================================

        [PropertyInfo(
            Direction.OutputData,
            "Identity Result",
            "Identity verification result",
            false)]

        public string IdentityResult
        {
            get => identityResult;
            private set
            {
                identityResult = value;
                OnPropertyChanged("IdentityResult");
            }
        }

        [PropertyInfo(
            Direction.OutputData,
            "Verification Log",
            "Detailed identity verification log",
            false)]

        public string VerificationLog
        {
            get => verificationLog;
            private set
            {
                verificationLog = value;
                OnPropertyChanged("VerificationLog");
            }
        }

        //====================================================
        // EXECUTE
        //====================================================

        public void Execute()
        {
            ResetIdentityDecisionForNewInput();

            if (string.IsNullOrWhiteSpace(CSR))
            {
                presentation.ShowUnverified(
                    settings.IdentityDocumentType,
                    "Waiting for CSR input...");
                return;
            }

            if (settings.Mode ==
                PKIIdentityVisualizerSettings.VerificationMode.Automatic)
            {
                StartNewAutomaticVerification(false);
                return;
            }

            LoadManualReview();
        }

        private void LoadManualReview()
        {
            CsrInformation information;
            string parseMessage;

            if (TryParseCsr(CSR, out information, out parseMessage))
            {
                VerificationLog =
                    "Manual identity review loaded." +
                    Environment.NewLine +
                    "Operator must approve or reject the applicant.";

                presentation.LoadCsr(
                    information.SubjectFields,
                    settings.IdentityDocumentType,
                    VerificationLog,
                    true,
                    false);
            }
            else
            {
                VerificationLog =
                    "Manual review cannot start: " +
                    parseMessage;

                presentation.ShowUnverified(
                    settings.IdentityDocumentType,
                    VerificationLog);
            }
        }

        public void ApproveIdentityFromPresentation()
        {
            CsrInformation information;
            string parseMessage;

            if (!TryParseCsr(CSR, out information, out parseMessage))
            {
                SetManualIdentityResult(
                    "INVALID",
                    "Manual approval blocked: " + parseMessage);
                return;
            }

            SetManualIdentityResult(
                "VALID",
                "Manual identity inspection: document matches the CSR applicant.");
        }

        public void RejectIdentityFromPresentation()
        {
            SetManualIdentityResult(
                "INVALID",
                "Manual identity inspection: document does not match the CSR applicant.");
        }

        public void ChangeIdentityDocumentTypeFromPresentation(
            PKIIdentityVisualizerSettings.IdentityType identityType)
        {
            ClearManualDecisionForEvidenceChange();
            settings.IdentityDocumentType = identityType;

            if (!string.IsNullOrWhiteSpace(CSR) &&
                settings.Mode ==
                PKIIdentityVisualizerSettings.VerificationMode.Automatic)
            {
                StartNewAutomaticVerification();
            }
        }

        private void SetManualIdentityResult(
            string result,
            string message)
        {
            lock (resultLock)
            {
                verificationGeneration++;
                manualIdentityDecision = result;
                IdentityResult = result;
                VerificationLog = message;
            }

            if (presentation != null)
            {
                presentation.FinishVerification(
                    IdentityResult,
                    VerificationLog);
            }
        }

        private void SettingsPropertyChanged(
            object sender,
            PropertyChangedEventArgs e)
        {
            if (e.PropertyName == "IdentityDocumentType" &&
                presentation != null)
            {
                presentation.UpdateIdentityDocumentType(
                    settings.IdentityDocumentType);
            }
        }

        public void StartNewAutomaticVerification()
        {
            StartNewAutomaticVerification(true);
        }

        private void StartNewAutomaticVerification(bool runInBackground)
        {
            int generation;

            lock (resultLock)
            {
                verificationGeneration++;
                generation = verificationGeneration;
                manualIdentityDecision = "";
                automaticIdentityResult = "UNVERIFIED";
                IdentityResult = "UNVERIFIED";
                VerificationLog = "Verifying...";
            }

            if (presentation != null)
            {
                presentation.ResetVerificationDisplay(
                    settings.IdentityDocumentType,
                    VerificationLog);
            }

            if (runInBackground)
            {
                ThreadPool.QueueUserWorkItem(
                    delegate
                    {
                        RunAutomaticVerification(generation);
                    });
            }
            else
            {
                RunAutomaticVerification(generation);
            }
        }

        private void RunAutomaticVerification(int generation)
        {
            CsrInformation information;
            string parseMessage;
            List<string> logLines = new List<string>();
            bool valid = true;

            if (!IsCurrentAutomaticGeneration(generation))
            {
                return;
            }

            presentation.BeginVerification(settings.IdentityDocumentType);
            RestoreManualDecisionToPresentation();

            AppendStep(logLines, generation, "Loading CSR...");
            Thread.Sleep(120);

            if (!TryParseCsr(CSR, out information, out parseMessage))
            {
                valid = false;
                AppendStep(logLines, generation, "CSR parsing failed: " + parseMessage);
                SetChecklistStateForRun(generation, "Subject", false);
                SetChecklistStateForRun(generation, "PublicKey", false);
                SetChecklistStateForRun(generation, "Signature", false);
                SetChecklistStateForRun(generation, "Email", false);
                SetChecklistStateForRun(generation, "Organization", false);
                SetChecklistStateForRun(generation, "Department", false);
                FinishVerification(generation, valid, logLines);
                return;
            }

            if (IsCurrentAutomaticGeneration(generation))
            {
                presentation.LoadCsr(
                    information.SubjectFields,
                    settings.IdentityDocumentType,
                    string.Join(Environment.NewLine, logLines),
                    false,
                    settings.Mode ==
                    PKIIdentityVisualizerSettings.VerificationMode.Automatic);
            }
            RestoreManualDecisionToPresentation();

            AppendStep(logLines, generation, "Parse Subject");
            bool subjectOk = information.SubjectFields.ContainsKey("CN") &&
                             !string.IsNullOrWhiteSpace(information.SubjectFields["CN"]);
            SetChecklistStateForRun(generation, "Subject", subjectOk);
            valid &= subjectOk;
            Thread.Sleep(120);

            AppendStep(logLines, generation, "Check Public Key");
            bool publicKeyOk = ValidatePublicKey(information.PublicKey);
            SetChecklistStateForRun(generation, "PublicKey", publicKeyOk);
            valid &= publicKeyOk;
            Thread.Sleep(120);

            AppendStep(logLines, generation, "Check Signature");
            bool signatureOk = ValidateSignatureBlock(
                information.SignatureAlgorithm,
                information.Signature);
            SetChecklistStateForRun(generation, "Signature", signatureOk);
            valid &= signatureOk;
            Thread.Sleep(120);

            AppendStep(logLines, generation, "Check Email");
            bool emailOk = information.SubjectFields.ContainsKey("E") &&
                           IsValidEmail(information.SubjectFields["E"]);
            SetChecklistStateForRun(generation, "Email", emailOk);
            valid &= emailOk;
            Thread.Sleep(120);

            AppendStep(logLines, generation, "Check Organization");
            bool organizationOk = information.SubjectFields.ContainsKey("O") &&
                                  !string.IsNullOrWhiteSpace(information.SubjectFields["O"]);
            SetChecklistStateForRun(generation, "Organization", organizationOk);
            valid &= organizationOk;
            Thread.Sleep(120);

            AppendStep(logLines, generation, "Check Department");
            bool departmentOk = information.SubjectFields.ContainsKey("OU") &&
                                !string.IsNullOrWhiteSpace(information.SubjectFields["OU"]);
            SetChecklistStateForRun(generation, "Department", departmentOk);
            valid &= departmentOk;
            Thread.Sleep(120);

            AppendStep(logLines, generation, "Compare Identity Evidence");
            bool identityEvidenceOk =
                presentation.CurrentDocumentMatches;
            valid &= identityEvidenceOk;
            Thread.Sleep(120);

            if (valid)
            {
                AppendStep(logLines, generation, "Identity Verified");
            }
            else
            {
                AppendStep(logLines, generation, "Identity verification failed");
            }

            FinishVerification(generation, valid, logLines);
        }

        private void AppendStep(
            List<string> logLines,
            int generation,
            string message)
        {
            logLines.Add("- " + message);
            string logText = string.Join(Environment.NewLine, logLines);

            lock (resultLock)
            {
                if (verificationGeneration == generation &&
                    string.IsNullOrEmpty(manualIdentityDecision))
                {
                    VerificationLog = logText;
                }
            }

            if (IsCurrentAutomaticGeneration(generation))
            {
                presentation.UpdateVerificationLog(logText);
            }
        }

        private void FinishVerification(
            int generation,
            bool valid,
            List<string> logLines)
        {
            string automaticResult = valid ? "VALID" : "INVALID";
            string automaticLog = string.Join(Environment.NewLine, logLines);
            string displayedResult;
            string displayedLog;

            lock (resultLock)
            {
                if (verificationGeneration != generation)
                {
                    return;
                }

                automaticIdentityResult = automaticResult;

                if (string.IsNullOrEmpty(manualIdentityDecision))
                {
                    IdentityResult = automaticIdentityResult;
                    VerificationLog = automaticLog;
                }

                displayedResult = IdentityResult;
                displayedLog = VerificationLog;
            }

            if (presentation != null)
            {
                presentation.FinishVerification(
                    displayedResult,
                    displayedLog);
            }

            OnPropertyChanged("IdentityResult");
            OnPropertyChanged("VerificationLog");
        }

        private void ResetIdentityDecisionForNewInput()
        {
            lock (resultLock)
            {
                verificationGeneration++;
                automaticIdentityResult = "UNVERIFIED";
                manualIdentityDecision = "";
                IdentityResult = "UNVERIFIED";
                VerificationLog = "Waiting...";
            }
        }

        private void ClearManualDecisionForEvidenceChange()
        {
            lock (resultLock)
            {
                verificationGeneration++;
                automaticIdentityResult = "UNVERIFIED";
                manualIdentityDecision = "";
                IdentityResult = "UNVERIFIED";
                VerificationLog = "Identity document changed. Verification must be refreshed.";
            }

            if (presentation != null)
            {
                presentation.FinishVerification(
                    IdentityResult,
                    VerificationLog);
            }
        }

        private bool IsCurrentAutomaticGeneration(int generation)
        {
            lock (resultLock)
            {
                return verificationGeneration == generation &&
                       string.IsNullOrEmpty(manualIdentityDecision);
            }
        }

        private void SetChecklistStateForRun(
            int generation,
            string item,
            bool valid)
        {
            if (IsCurrentAutomaticGeneration(generation))
            {
                presentation.SetChecklistState(item, valid);
            }
        }

        private void RestoreManualDecisionToPresentation()
        {
            string displayedResult;
            string displayedLog;

            lock (resultLock)
            {
                if (string.IsNullOrEmpty(manualIdentityDecision))
                {
                    return;
                }

                displayedResult = IdentityResult;
                displayedLog = VerificationLog;
            }

            if (presentation != null)
            {
                presentation.FinishVerification(
                    displayedResult,
                    displayedLog);
            }
        }

        private bool TryParseCsr(
            string csr,
            out CsrInformation information,
            out string message)
        {
            information = new CsrInformation();
            message = "";

            if (string.IsNullOrWhiteSpace(csr))
            {
                message = "CSR is empty.";
                return false;
            }

            string signedData =
                ExtractSection(
                    csr,
                    "-----BEGIN CRYPXURY CSR SIGNED DATA-----",
                    "-----END CRYPXURY CSR SIGNED DATA-----");
            string source =
                string.IsNullOrWhiteSpace(signedData)
                    ? csr
                    : signedData;

            information.Subject =
                ExtractSection(source, "Subject:", "Public Key:");
            information.PublicKey =
                ExtractSection(source, "Public Key:", "Signature Algorithm:");
            information.SignatureAlgorithm =
                ExtractFromMarkerToEnd(source, "Signature Algorithm:");
            information.Signature =
                ExtractSection(csr, "Signature:", "-----END CERTIFICATE REQUEST-----");

            if (string.IsNullOrWhiteSpace(information.Subject))
            {
                message = "Missing Subject section.";
                return false;
            }

            if (string.IsNullOrWhiteSpace(information.PublicKey))
            {
                message = "Missing Public Key section.";
                return false;
            }

            if (string.IsNullOrWhiteSpace(information.SignatureAlgorithm))
            {
                message = "Missing Signature Algorithm section.";
                return false;
            }

            if (string.IsNullOrWhiteSpace(information.Signature))
            {
                message = "Missing Signature section.";
                return false;
            }

            information.SubjectFields = ParseSubject(information.Subject);
            return true;
        }

        private string ExtractSection(
            string text,
            string startMarker,
            string endMarker)
        {
            Regex regex = new Regex(
                Regex.Escape(startMarker) + @"\s*(?<value>.*?)\s*" + Regex.Escape(endMarker),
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

        private Dictionary<string, string> ParseSubject(string subject)
        {
            Dictionary<string, string> fields =
                new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

            string[] lines = subject.Replace("\r", "").Split('\n');

            foreach (string rawLine in lines)
            {
                string line = rawLine.Trim();
                int separatorIndex = line.IndexOf('=');

                if (separatorIndex <= 0)
                {
                    continue;
                }

                string key = line.Substring(0, separatorIndex).Trim();
                string value = line.Substring(separatorIndex + 1).Trim();

                if (!fields.ContainsKey(key))
                {
                    fields.Add(key, value);
                }
            }

            return fields;
        }

        private bool ValidatePublicKey(string publicKey)
        {
            if (string.IsNullOrWhiteSpace(publicKey))
            {
                return false;
            }

            string trimmedKey = publicKey.Trim();

            if (trimmedKey.Contains("CRYPXURY RSA PUBLIC KEY"))
            {
                return trimmedKey.Contains("Modulus:") &&
                       trimmedKey.Contains("Exponent:");
            }

            if (trimmedKey.Contains("CRYPXURY ECDSA PUBLIC KEY"))
            {
                return trimmedKey.Contains("Curve:") &&
                       trimmedKey.Contains("QX:") &&
                       trimmedKey.Contains("QY:");
            }

            if (trimmedKey.Contains("CRYPXURY ML-DSA PUBLIC KEY"))
            {
                return trimmedKey.Contains("TEACHING PLACEHOLDER");
            }

            if (trimmedKey.StartsWith("ECDSA-", StringComparison.OrdinalIgnoreCase))
            {
                return Regex.IsMatch(
                    trimmedKey,
                    @"^ECDSA-P(256|384|521)-PUBLIC-[0-9a-fA-F-]{36}$");
            }

            if (trimmedKey.StartsWith("MLDSA-", StringComparison.OrdinalIgnoreCase))
            {
                return Regex.IsMatch(
                    trimmedKey,
                    @"^MLDSA-(44|65|87)-PUBLIC-[0-9a-fA-F-]{36}$");
            }

            try
            {
                byte[] publicKeyBlob = Convert.FromBase64String(trimmedKey);

                using (RSACryptoServiceProvider rsa =
                    new RSACryptoServiceProvider())
                {
                    rsa.ImportCspBlob(publicKeyBlob);
                    return rsa.PublicOnly && rsa.KeySize >= 2048;
                }
            }
            catch
            {
                return false;
            }
        }

        private bool ValidateSignatureBlock(
            string signatureAlgorithm,
            string signature)
        {
            if (string.IsNullOrWhiteSpace(signatureAlgorithm) ||
                string.IsNullOrWhiteSpace(signature))
            {
                return false;
            }

            string algorithm = signatureAlgorithm.Trim();

            bool knownAlgorithm =
                algorithm == "SHA256withRSA" ||
                algorithm == "SHA384withRSA" ||
                algorithm == "SHA512withRSA" ||
                algorithm == "ECDSAwithSHA256" ||
                algorithm == "ML-DSA" ||
                algorithm == "ML-DSA-PLACEHOLDER";

            if (!knownAlgorithm)
            {
                return false;
            }

            try
            {
                byte[] signatureBytes =
                    Convert.FromBase64String(signature.Trim());

                return signatureBytes.Length >= 32;
            }
            catch
            {
                return false;
            }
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

        //====================================================
        // EVENTS
        //====================================================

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

        public ISettings Settings => settings;

        public UserControl Presentation => presentation;

        public void Stop() { }

        public void Initialize() { }

        public void Dispose() { }

        public void PreExecution() { }

        public void PostExecution() { }

        private class CsrInformation
        {
            public string Subject { get; set; }

            public string PublicKey { get; set; }

            public string SignatureAlgorithm { get; set; }

            public string Signature { get; set; }

            public Dictionary<string, string> SubjectFields { get; set; } =
                new Dictionary<string, string>();
        }
    }
}
