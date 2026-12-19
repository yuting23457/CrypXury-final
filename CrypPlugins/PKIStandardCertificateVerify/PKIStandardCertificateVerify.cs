using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Windows.Controls;

namespace CrypTool.Plugins.PKIStandardCertificateVerify
{
    [PluginInfo(
        "PKI Standard Certificate Verify",
        "Verify a real standard X.509 certificate with X509Certificate2 and X509Chain",
        "PKIStandardCertificateVerify/userdoc.xml",
        new[] { "CrypWin/images/default.png" })]
    [ComponentCategory(ComponentCategory.Protocols)]
    public class PKIStandardCertificateVerify : ICrypComponent
    {
        private const string ServerAuthOid = "1.3.6.1.5.5.7.3.1";
        private const string ClientAuthOid = "1.3.6.1.5.5.7.3.2";
        private const string CodeSigningOid = "1.3.6.1.5.5.7.3.3";
        private const string EmailProtectionOid = "1.3.6.1.5.5.7.3.4";
        private const string SubjectAlternativeNameOid = "2.5.29.17";
        private const string CrlDistributionPointsOid = "2.5.29.31";
        private const string AuthorityInformationAccessOid = "1.3.6.1.5.5.7.1.1";

        private readonly PKIStandardCertificateVerifySettings settings =
            new PKIStandardCertificateVerifySettings();
        private readonly PKIStandardCertificateVerifyPresentation presentation =
            new PKIStandardCertificateVerifyPresentation();

        private string standardCertificateDerBase64;
        private string expectedHostName;
        private string result;
        private string detail;
        private string validationChecklist;
        private string certificateSummary;
        private string chainSummary;

        [PropertyInfo(Direction.InputData, "X.509 DER Base64", "Standard X.509 DER certificate encoded as Base64", true)]
        public string StandardCertificateDerBase64
        {
            get { return standardCertificateDerBase64; }
            set { standardCertificateDerBase64 = value; }
        }

        [PropertyInfo(Direction.InputData, "Expected Host Name", "Expected DNS hostname for SAN/CN validation", false)]
        public string ExpectedHostName
        {
            get { return expectedHostName; }
            set { expectedHostName = value; }
        }

        [PropertyInfo(Direction.OutputData, "Result", "Overall X.509 verification result", false)]
        public string Result
        {
            get { return result; }
            private set
            {
                result = value;
                OnPropertyChanged("Result");
            }
        }

        [PropertyInfo(Direction.OutputData, "Detail", "Detailed validation result", false)]
        public string Detail
        {
            get { return detail; }
            private set
            {
                detail = value;
                OnPropertyChanged("Detail");
            }
        }

        [PropertyInfo(Direction.OutputData, "Validation Checklist", "Step-by-step X.509 validation checklist", false)]
        public string ValidationChecklist
        {
            get { return validationChecklist; }
            private set
            {
                validationChecklist = value;
                OnPropertyChanged("ValidationChecklist");
            }
        }

        [PropertyInfo(Direction.OutputData, "Certificate Summary", "Summary of the verified X.509 certificate", false)]
        public string CertificateSummary
        {
            get { return certificateSummary; }
            private set
            {
                certificateSummary = value;
                OnPropertyChanged("CertificateSummary");
            }
        }

        [PropertyInfo(Direction.OutputData, "Chain Summary", "Summary of the X.509 certificate chain", false)]
        public string ChainSummary
        {
            get { return chainSummary; }
            private set
            {
                chainSummary = value;
                OnPropertyChanged("ChainSummary");
            }
        }

        public void Execute()
        {
            ResetOutputs();
            UpdatePresentation("-", "-", "-", "-", "-", "-");

            StringBuilder checklist = new StringBuilder();
            StringBuilder details = new StringBuilder();

            if (string.IsNullOrWhiteSpace(StandardCertificateDerBase64))
            {
                checklist.AppendLine("[FAIL] Certificate format - no X.509 DER Base64 input");
                Result = "INVALID";
                ValidationChecklist = checklist.ToString().TrimEnd();
                Detail = "No X.509 DER Base64 input was provided.";
                UpdatePresentation("-", "-", "-", "-", "-", "-");
                return;
            }

            byte[] derBytes;
            X509Certificate2 certificate;
            string loadMessage;
            if (!TryLoadCertificate(
                    StandardCertificateDerBase64,
                    out derBytes,
                    out certificate,
                    out loadMessage))
            {
                checklist.AppendLine("[FAIL] Certificate format - " + loadMessage);
                Result = "INVALID";
                ValidationChecklist = checklist.ToString().TrimEnd();
                Detail = "Certificate format validation failed." + Environment.NewLine + loadMessage;
                UpdatePresentation("-", "-", "-", "-", "-", "-");
                return;
            }

            using (certificate)
            {
                checklist.AppendLine("[OK] Certificate format");

                string subject = Safe(certificate.Subject);
                string issuer = Safe(certificate.Issuer);
                string serial = Safe(certificate.SerialNumber);
                string validityText =
                    certificate.NotBefore.ToUniversalTime().ToString("u") +
                    " to " +
                    certificate.NotAfter.ToUniversalTime().ToString("u");
                string signatureAlgorithm = Safe(certificate.SignatureAlgorithm.FriendlyName);
                string publicKeyAlgorithm = Safe(certificate.PublicKey.Oid.FriendlyName);
                RevocationEndpointInfo endpointInfo =
                    ExtractRevocationEndpointInfo(certificate);

                CertificateSummary = BuildCertificateSummary(certificate, endpointInfo);

                bool validityOk = CheckValidity(certificate, checklist, details);
                ChainValidationResult chainResult = CheckChain(certificate, checklist, details);
                AppendRevocationEndpointDetail(details, endpointInfo);
                bool keyUsageOk = CheckKeyUsage(certificate, checklist, details);
                bool ekuOk = CheckExtendedKeyUsage(certificate, checklist, details);
                HostnameValidationResult hostnameResult =
                    CheckHostname(certificate, checklist, details);

                bool finalOk =
                    validityOk &&
                    chainResult.IsValidForFinalResult &&
                    keyUsageOk &&
                    ekuOk &&
                    chainResult.Revocation.IsValidForFinalResult &&
                    hostnameResult.IsValidForFinalResult;
                Result = DetermineFinalResult(
                    finalOk,
                    chainResult,
                    validityOk,
                    keyUsageOk,
                    ekuOk,
                    hostnameResult);
                ValidationChecklist = checklist.ToString().TrimEnd();
                Detail = BuildDetail(details, Result);

                UpdatePresentation(
                    subject,
                    issuer,
                    serial,
                    validityText,
                    signatureAlgorithm,
                    publicKeyAlgorithm,
                    chainResult.Revocation,
                    endpointInfo,
                    hostnameResult);
            }
        }

        private bool TryLoadCertificate(
            string base64Text,
            out byte[] derBytes,
            out X509Certificate2 certificate,
            out string message)
        {
            derBytes = new byte[0];
            certificate = null;
            message = "";

            try
            {
                derBytes = Convert.FromBase64String(base64Text.Trim());
            }
            catch (FormatException ex)
            {
                message = "input is not valid Base64: " + ex.Message;
                return false;
            }

            try
            {
                certificate = new X509Certificate2(derBytes);
                message = "certificate loaded.";
                return true;
            }
            catch (CryptographicException ex)
            {
                message = "decoded bytes are not a valid X.509 certificate: " + ex.Message;
                return false;
            }
            catch (ArgumentException ex)
            {
                message = "decoded bytes are not a valid X.509 certificate: " + ex.Message;
                return false;
            }
        }

        private bool CheckValidity(
            X509Certificate2 certificate,
            StringBuilder checklist,
            StringBuilder details)
        {
            DateTime now = DateTime.Now;
            if (now < certificate.NotBefore)
            {
                checklist.AppendLine("[FAIL] Validity period - certificate not yet valid");
                details.AppendLine("Validity: certificate is not valid before " + certificate.NotBefore.ToUniversalTime().ToString("u"));
                return false;
            }

            if (now > certificate.NotAfter)
            {
                checklist.AppendLine("[FAIL] Validity period - certificate expired");
                details.AppendLine("Validity: certificate expired at " + certificate.NotAfter.ToUniversalTime().ToString("u"));
                return false;
            }

            checklist.AppendLine("[OK] Validity period");
            return true;
        }

        private ChainValidationResult CheckChain(
            X509Certificate2 certificate,
            StringBuilder checklist,
            StringBuilder details)
        {
            using (X509Chain chain = new X509Chain())
            {
                chain.ChainPolicy.VerificationFlags = X509VerificationFlags.NoFlag;
                chain.ChainPolicy.RevocationMode = MapRevocationMode();
                chain.ChainPolicy.RevocationFlag = X509RevocationFlag.EntireChain;

                bool chainOk = chain.Build(certificate);
                ChainSummary = BuildChainSummary(chain);

                string nonRevocationStatus = BuildChainStatusText(chain, false);
                bool hasNonRevocationErrors = !string.IsNullOrWhiteSpace(nonRevocationStatus);

                if (chainOk || !hasNonRevocationErrors)
                {
                    checklist.AppendLine(chainOk
                        ? "[OK] Certificate chain"
                        : "[OK] Certificate chain - no non-revocation chain errors reported");
                    checklist.AppendLine("[OK] Signature / Integrity - verified by X509Chain");
                }
                else
                {
                    checklist.AppendLine("[FAIL] Certificate chain - " + nonRevocationStatus);
                    checklist.AppendLine("[FAIL] Signature / Integrity - chain validation failed");
                    details.AppendLine("Chain validation failed: " + nonRevocationStatus);
                }

                RevocationValidationResult revocationResult;
                if (settings.RevocationMode ==
                    PKIStandardCertificateVerifySettings.StandardRevocationMode.NoCheck)
                {
                    revocationResult = CreateSkippedRevocationResult();
                    checklist.AppendLine("[SKIPPED] Revocation - No Check");
                }
                else
                {
                    revocationResult = ClassifyRevocation(chain);
                    AppendRevocationChecklist(revocationResult, checklist);
                }

                AppendRevocationDetail(details, revocationResult);

                return new ChainValidationResult
                {
                    IsValidForFinalResult = !hasNonRevocationErrors,
                    Revocation = revocationResult
                };
            }
        }

        private X509RevocationMode MapRevocationMode()
        {
            if (settings.RevocationMode ==
                PKIStandardCertificateVerifySettings.StandardRevocationMode.Online)
            {
                return X509RevocationMode.Online;
            }

            if (settings.RevocationMode ==
                PKIStandardCertificateVerifySettings.StandardRevocationMode.Offline)
            {
                return X509RevocationMode.Offline;
            }

            return X509RevocationMode.NoCheck;
        }

        private RevocationValidationResult CreateSkippedRevocationResult()
        {
            return new RevocationValidationResult
            {
                Mode = GetRevocationModeText(),
                Result = "SKIPPED",
                Status = "No Check",
                IsValidForFinalResult = true
            };
        }

        private RevocationValidationResult ClassifyRevocation(X509Chain chain)
        {
            string revocationStatus = GetRevocationStatusText(chain);
            if (HasChainStatus(chain, X509ChainStatusFlags.Revoked))
            {
                return new RevocationValidationResult
                {
                    Mode = GetRevocationModeText(),
                    Result = "REVOKED",
                    Status = string.IsNullOrWhiteSpace(revocationStatus)
                        ? "Revoked"
                        : revocationStatus,
                    IsValidForFinalResult = false
                };
            }

            if (HasChainStatus(chain, X509ChainStatusFlags.RevocationStatusUnknown) ||
                HasChainStatus(chain, X509ChainStatusFlags.OfflineRevocation))
            {
                return new RevocationValidationResult
                {
                    Mode = GetRevocationModeText(),
                    Result = "UNKNOWN",
                    Status = string.IsNullOrWhiteSpace(revocationStatus)
                        ? "Revocation status could not be determined"
                        : revocationStatus,
                    IsValidForFinalResult = false
                };
            }

            return new RevocationValidationResult
            {
                Mode = GetRevocationModeText(),
                Result = "GOOD",
                Status = "No revocation errors reported",
                IsValidForFinalResult = true
            };
        }

        private void AppendRevocationChecklist(
            RevocationValidationResult revocationResult,
            StringBuilder checklist)
        {
            if ("GOOD".Equals(revocationResult.Result, StringComparison.OrdinalIgnoreCase))
            {
                checklist.AppendLine("[OK] Revocation - no revocation error reported");
                return;
            }

            if ("REVOKED".Equals(revocationResult.Result, StringComparison.OrdinalIgnoreCase))
            {
                checklist.AppendLine("[FAIL] Revocation - certificate revoked");
                return;
            }

            if ("UNKNOWN".Equals(revocationResult.Result, StringComparison.OrdinalIgnoreCase))
            {
                string modeText = "Offline".Equals(revocationResult.Mode, StringComparison.OrdinalIgnoreCase)
                    ? "revocation status unavailable offline"
                    : "revocation status could not be determined";
                checklist.AppendLine("[UNKNOWN] Revocation - " + modeText);
                return;
            }

            checklist.AppendLine("[SKIPPED] Revocation - No Check");
        }

        private void AppendRevocationDetail(
            StringBuilder details,
            RevocationValidationResult revocationResult)
        {
            details.AppendLine("Revocation Validation");
            details.AppendLine("Mode: " + Safe(revocationResult.Mode));
            details.AppendLine("Result: " + Safe(revocationResult.Result));
            details.AppendLine("Chain Revocation Status: " + Safe(revocationResult.Status));
        }

        private bool HasChainStatus(
            X509Chain chain,
            X509ChainStatusFlags expected)
        {
            foreach (X509ChainStatus status in chain.ChainStatus)
            {
                if ((status.Status & expected) != 0)
                {
                    return true;
                }
            }

            return false;
        }

        private string GetRevocationStatusText(X509Chain chain)
        {
            StringBuilder builder = new StringBuilder();
            foreach (X509ChainStatus status in chain.ChainStatus)
            {
                if (IsRevocationStatus(status.Status))
                {
                    AppendCommaSeparated(builder, status.Status.ToString());
                }
            }

            return builder.ToString();
        }

        private bool IsRevocationStatus(X509ChainStatusFlags flags)
        {
            return
                (flags & X509ChainStatusFlags.Revoked) != 0 ||
                (flags & X509ChainStatusFlags.RevocationStatusUnknown) != 0 ||
                (flags & X509ChainStatusFlags.OfflineRevocation) != 0;
        }

        private string GetRevocationModeText()
        {
            if (settings.RevocationMode ==
                PKIStandardCertificateVerifySettings.StandardRevocationMode.Online)
            {
                return "Online";
            }

            if (settings.RevocationMode ==
                PKIStandardCertificateVerifySettings.StandardRevocationMode.Offline)
            {
                return "Offline";
            }

            return "No Check";
        }

        private bool CheckKeyUsage(
            X509Certificate2 certificate,
            StringBuilder checklist,
            StringBuilder details)
        {
            X509KeyUsageExtension keyUsage = FindKeyUsage(certificate);
            string keyUsageText = keyUsage == null
                ? "not present"
                : keyUsage.KeyUsages.ToString();

            if (settings.ExpectedUsage ==
                PKIStandardCertificateVerifySettings.StandardExpectedUsage.Any)
            {
                checklist.AppendLine("[SKIPPED] Key Usage - Any (" + keyUsageText + ")");
                return true;
            }

            if (keyUsage == null)
            {
                checklist.AppendLine("[FAIL] Key Usage - extension not present");
                details.AppendLine("Key Usage: expected " + GetExpectedUsageText() + ", but the extension is not present.");
                return false;
            }

            X509KeyUsageFlags expectedFlag =
                settings.ExpectedUsage ==
                PKIStandardCertificateVerifySettings.StandardExpectedUsage.DigitalSignature
                    ? X509KeyUsageFlags.DigitalSignature
                    : X509KeyUsageFlags.KeyEncipherment;

            if ((keyUsage.KeyUsages & expectedFlag) == expectedFlag)
            {
                checklist.AppendLine("[OK] Key Usage - " + GetExpectedUsageText());
                return true;
            }

            checklist.AppendLine("[FAIL] Key Usage - expected " + GetExpectedUsageText());
            details.AppendLine("Key Usage: expected " + GetExpectedUsageText() + ", actual " + keyUsageText + ".");
            return false;
        }

        private X509KeyUsageExtension FindKeyUsage(X509Certificate2 certificate)
        {
            foreach (X509Extension extension in certificate.Extensions)
            {
                X509KeyUsageExtension keyUsage =
                    extension as X509KeyUsageExtension;
                if (keyUsage != null)
                {
                    return keyUsage;
                }
            }

            return null;
        }

        private bool CheckExtendedKeyUsage(
            X509Certificate2 certificate,
            StringBuilder checklist,
            StringBuilder details)
        {
            string expectedOid = GetExpectedEkuOid();
            X509EnhancedKeyUsageExtension eku = FindEnhancedKeyUsage(certificate);
            string ekuText = eku == null
                ? "not present"
                : BuildEnhancedKeyUsageText(eku);

            if (settings.ExpectedEKU ==
                PKIStandardCertificateVerifySettings.StandardExpectedEku.Any)
            {
                checklist.AppendLine("[SKIPPED] Extended Key Usage - Any (" + ekuText + ")");
                return true;
            }

            if (eku == null)
            {
                checklist.AppendLine("[FAIL] Extended Key Usage - extension not present");
                details.AppendLine("Extended Key Usage: expected " + GetExpectedEkuText() + ", but the extension is not present.");
                return false;
            }

            foreach (Oid oid in eku.EnhancedKeyUsages)
            {
                if (oid.Value == expectedOid)
                {
                    checklist.AppendLine("[OK] Extended Key Usage - " + GetExpectedEkuText());
                    return true;
                }
            }

            checklist.AppendLine("[FAIL] Extended Key Usage - expected " + GetExpectedEkuText());
            details.AppendLine("Extended Key Usage: expected " + GetExpectedEkuText() + ", actual " + ekuText + ".");
            return false;
        }

        private X509EnhancedKeyUsageExtension FindEnhancedKeyUsage(
            X509Certificate2 certificate)
        {
            foreach (X509Extension extension in certificate.Extensions)
            {
                X509EnhancedKeyUsageExtension eku =
                    extension as X509EnhancedKeyUsageExtension;
                if (eku != null)
                {
                    return eku;
                }
            }

            return null;
        }

        private string BuildEnhancedKeyUsageText(
            X509EnhancedKeyUsageExtension eku)
        {
            StringBuilder builder = new StringBuilder();
            foreach (Oid oid in eku.EnhancedKeyUsages)
            {
                string friendly = string.IsNullOrWhiteSpace(oid.FriendlyName)
                    ? oid.Value
                    : oid.FriendlyName + " (" + oid.Value + ")";
                AppendCommaSeparated(builder, friendly);
            }

            return builder.Length == 0 ? "-" : builder.ToString();
        }

        private string GetExpectedEkuOid()
        {
            if (settings.ExpectedEKU ==
                PKIStandardCertificateVerifySettings.StandardExpectedEku.ServerAuthentication)
            {
                return ServerAuthOid;
            }

            if (settings.ExpectedEKU ==
                PKIStandardCertificateVerifySettings.StandardExpectedEku.ClientAuthentication)
            {
                return ClientAuthOid;
            }

            if (settings.ExpectedEKU ==
                PKIStandardCertificateVerifySettings.StandardExpectedEku.CodeSigning)
            {
                return CodeSigningOid;
            }

            if (settings.ExpectedEKU ==
                PKIStandardCertificateVerifySettings.StandardExpectedEku.EmailProtection)
            {
                return EmailProtectionOid;
            }

            return "";
        }

        private string GetExpectedEkuText()
        {
            if (settings.ExpectedEKU ==
                PKIStandardCertificateVerifySettings.StandardExpectedEku.ServerAuthentication)
            {
                return "Server Authentication";
            }

            if (settings.ExpectedEKU ==
                PKIStandardCertificateVerifySettings.StandardExpectedEku.ClientAuthentication)
            {
                return "Client Authentication";
            }

            if (settings.ExpectedEKU ==
                PKIStandardCertificateVerifySettings.StandardExpectedEku.CodeSigning)
            {
                return "Code Signing";
            }

            if (settings.ExpectedEKU ==
                PKIStandardCertificateVerifySettings.StandardExpectedEku.EmailProtection)
            {
                return "Email Protection";
            }

            return "Any";
        }

        private string GetExpectedUsageText()
        {
            if (settings.ExpectedUsage ==
                PKIStandardCertificateVerifySettings.StandardExpectedUsage.DigitalSignature)
            {
                return "Digital Signature";
            }

            if (settings.ExpectedUsage ==
                PKIStandardCertificateVerifySettings.StandardExpectedUsage.KeyEncipherment)
            {
                return "Key Encipherment";
            }

            return "Any";
        }

        private HostnameValidationResult CheckHostname(
            X509Certificate2 certificate,
            StringBuilder checklist,
            StringBuilder details)
        {
            HostnameValidationResult result = new HostnameValidationResult();
            List<string> dnsNames = GetSubjectAlternativeNameDnsNames(certificate);
            string sanText = BuildDnsNamesText(dnsNames);
            checklist.AppendLine("[INFO] SAN DNS Names - " + sanText);

            if (string.IsNullOrWhiteSpace(ExpectedHostName))
            {
                result.Status = "SKIPPED";
                result.Source = "-";
                result.ExpectedHostname = "-";
                result.MatchedName = "-";
                result.IsValidForFinalResult = true;
                checklist.AppendLine("[SKIPPED] Hostname validation - no expected hostname");
                AppendHostnameDetail(details, result, sanText);
                return result;
            }

            string normalizedHost;
            string normalizationMessage;
            if (!TryNormalizeExpectedHostname(
                    ExpectedHostName,
                    out normalizedHost,
                    out normalizationMessage))
            {
                result.Status = "FAIL";
                result.Source = "Input";
                result.ExpectedHostname = ExpectedHostName.Trim();
                result.MatchedName = "-";
                result.IsValidForFinalResult = false;
                checklist.AppendLine("[FAIL] Hostname validation - INVALID HOSTNAME INPUT");
                details.AppendLine("Expected Hostname: " + ExpectedHostName.Trim());
                details.AppendLine("Hostname Result: INVALID HOSTNAME INPUT");
                details.AppendLine(normalizationMessage);
                return result;
            }

            result.ExpectedHostname = normalizedHost;

            IPAddress ipAddress;
            if (IPAddress.TryParse(normalizedHost, out ipAddress))
            {
                result.Status = "FAIL";
                result.Source = "IP Address";
                result.MatchedName = "-";
                result.IsValidForFinalResult = false;
                checklist.AppendLine("[FAIL] Hostname validation - IP address hostname validation: NOT IMPLEMENTED");
                details.AppendLine("Expected Hostname: " + normalizedHost);
                details.AppendLine("Certificate DNS Names: " + sanText);
                details.AppendLine("Hostname Source: IP Address");
                details.AppendLine("Hostname Result: NOT IMPLEMENTED");
                return result;
            }

            string matchedName;
            if (dnsNames.Count > 0)
            {
                result.Source = "Subject Alternative Name";
                if (TryMatchAnyDnsName(normalizedHost, dnsNames, out matchedName))
                {
                    result.Status = "PASS";
                    result.MatchedName = matchedName;
                    result.IsValidForFinalResult = true;
                    checklist.AppendLine("[OK] Hostname validation - " + normalizedHost + " matches " + matchedName);
                }
                else
                {
                    result.Status = "FAIL";
                    result.MatchedName = "-";
                    result.IsValidForFinalResult = false;
                    checklist.AppendLine("[FAIL] Hostname validation - " + normalizedHost + " does not match certificate SAN");
                }

                AppendHostnameDetail(details, result, sanText);
                return result;
            }

            string subjectCn = GetSubjectCommonName(certificate);
            result.Source = "Subject CN fallback";
            if (!string.IsNullOrWhiteSpace(subjectCn) &&
                TryMatchCertificateName(normalizedHost, subjectCn, out matchedName))
            {
                result.Status = "PASS";
                result.MatchedName = matchedName;
                result.IsValidForFinalResult = true;
                checklist.AppendLine("[OK] Hostname validation - matched Subject CN (SAN DNS names not present)");
            }
            else
            {
                result.Status = "FAIL";
                result.MatchedName = "-";
                result.IsValidForFinalResult = false;
                checklist.AppendLine("[FAIL] Hostname validation - " + normalizedHost + " does not match Subject CN fallback");
            }

            AppendHostnameDetail(
                details,
                result,
                "SAN DNS Names not present; Subject CN: " + Safe(subjectCn));
            return result;
        }

        private string GetSubjectAlternativeNameText(
            X509Certificate2 certificate)
        {
            List<string> dnsNames = GetSubjectAlternativeNameDnsNames(certificate);
            if (dnsNames.Count > 0)
            {
                return "DNS Names: " + BuildDnsNamesText(dnsNames);
            }

            foreach (X509Extension extension in certificate.Extensions)
            {
                if (extension.Oid != null &&
                    extension.Oid.Value == SubjectAlternativeNameOid)
                {
                    return "present, raw: " + NormalizeSingleLine(extension.Format(true));
                }
            }

            return "SAN extension not present";
        }

        private List<string> GetSubjectAlternativeNameDnsNames(
            X509Certificate2 certificate)
        {
            List<string> dnsNames = new List<string>();
            foreach (X509Extension extension in certificate.Extensions)
            {
                if (extension.Oid != null &&
                    extension.Oid.Value == SubjectAlternativeNameOid)
                {
                    AddDnsNamesFromFormattedExtension(
                        extension.Format(true),
                        dnsNames);
                }
            }

            return dnsNames;
        }

        private void AddDnsNamesFromFormattedExtension(
            string formatted,
            List<string> dnsNames)
        {
            if (string.IsNullOrWhiteSpace(formatted))
            {
                return;
            }

            string normalized = formatted.Replace("\r", "\n");
            string[] parts = normalized.Split(new[] { '\n', ',' }, StringSplitOptions.RemoveEmptyEntries);
            foreach (string rawPart in parts)
            {
                string part = rawPart.Trim();
                string value = "";
                if (part.StartsWith("DNS Name=", StringComparison.OrdinalIgnoreCase))
                {
                    value = part.Substring("DNS Name=".Length).Trim();
                }
                else if (part.StartsWith("DNS Name:", StringComparison.OrdinalIgnoreCase))
                {
                    value = part.Substring("DNS Name:".Length).Trim();
                }
                else if (part.StartsWith("DNS=", StringComparison.OrdinalIgnoreCase))
                {
                    value = part.Substring("DNS=".Length).Trim();
                }

                if (!string.IsNullOrWhiteSpace(value))
                {
                    dnsNames.Add(value);
                }
            }
        }

        private string BuildDnsNamesText(List<string> dnsNames)
        {
            if (dnsNames == null || dnsNames.Count == 0)
            {
                return "SAN DNS Names not present";
            }

            StringBuilder builder = new StringBuilder();
            foreach (string dnsName in dnsNames)
            {
                AppendCommaSeparated(builder, dnsName);
            }

            return builder.ToString();
        }

        private bool TryNormalizeExpectedHostname(
            string input,
            out string normalizedHost,
            out string message)
        {
            normalizedHost = "";
            message = "";

            if (string.IsNullOrWhiteSpace(input))
            {
                message = "Expected hostname is empty.";
                return false;
            }

            string candidate = input.Trim();
            if (candidate.IndexOf("://", StringComparison.Ordinal) >= 0 ||
                candidate.IndexOf('/') >= 0 ||
                candidate.IndexOf('\\') >= 0 ||
                candidate.IndexOf(':') >= 0 ||
                ContainsWhitespace(candidate))
            {
                message = "ExpectedHostName must be a hostname only, not a URL, path, or host:port value.";
                return false;
            }

            candidate = candidate.TrimEnd('.');
            if (string.IsNullOrWhiteSpace(candidate))
            {
                message = "Expected hostname is empty after normalization.";
                return false;
            }

            IPAddress ipAddress;
            if (IPAddress.TryParse(candidate, out ipAddress))
            {
                normalizedHost = candidate;
                return true;
            }

            try
            {
                IdnMapping idn = new IdnMapping();
                candidate = idn.GetAscii(candidate);
            }
            catch (ArgumentException ex)
            {
                message = "IDN hostname validation not supported in this version for this input: " + ex.Message;
                return false;
            }

            candidate = candidate.TrimEnd('.').ToLowerInvariant();
            if (!IsValidDnsHostname(candidate))
            {
                message = "ExpectedHostName contains invalid DNS hostname characters or labels.";
                return false;
            }

            normalizedHost = candidate;
            return true;
        }

        private bool ContainsWhitespace(string value)
        {
            foreach (char character in value)
            {
                if (char.IsWhiteSpace(character))
                {
                    return true;
                }
            }

            return false;
        }

        private bool IsValidDnsHostname(string hostname)
        {
            if (string.IsNullOrWhiteSpace(hostname) ||
                hostname.Length > 253 ||
                hostname.StartsWith(".", StringComparison.Ordinal) ||
                hostname.EndsWith(".", StringComparison.Ordinal) ||
                hostname.IndexOf("..", StringComparison.Ordinal) >= 0)
            {
                return false;
            }

            string[] labels = hostname.Split('.');
            foreach (string label in labels)
            {
                if (!IsValidDnsLabel(label))
                {
                    return false;
                }
            }

            return true;
        }

        private bool IsValidDnsLabel(string label)
        {
            if (string.IsNullOrWhiteSpace(label) || label.Length > 63)
            {
                return false;
            }

            if (label.StartsWith("-", StringComparison.Ordinal) ||
                label.EndsWith("-", StringComparison.Ordinal))
            {
                return false;
            }

            foreach (char character in label)
            {
                bool valid =
                    (character >= 'a' && character <= 'z') ||
                    (character >= 'A' && character <= 'Z') ||
                    (character >= '0' && character <= '9') ||
                    character == '-';
                if (!valid)
                {
                    return false;
                }
            }

            return true;
        }

        private bool TryMatchAnyDnsName(
            string normalizedHost,
            List<string> dnsNames,
            out string matchedName)
        {
            matchedName = "";
            foreach (string dnsName in dnsNames)
            {
                if (TryMatchCertificateName(
                        normalizedHost,
                        dnsName,
                        out matchedName))
                {
                    return true;
                }
            }

            return false;
        }

        private bool TryMatchCertificateName(
            string normalizedHost,
            string certificateName,
            out string matchedName)
        {
            matchedName = "";
            string normalizedCertificateName;
            if (!TryNormalizeCertificateDnsName(
                    certificateName,
                    out normalizedCertificateName))
            {
                return false;
            }

            if (normalizedHost.Equals(
                    normalizedCertificateName,
                    StringComparison.OrdinalIgnoreCase))
            {
                matchedName = certificateName.Trim();
                return true;
            }

            if (IsValidLeftMostWildcard(normalizedCertificateName) &&
                WildcardMatches(normalizedHost, normalizedCertificateName))
            {
                matchedName = certificateName.Trim();
                return true;
            }

            return false;
        }

        private bool TryNormalizeCertificateDnsName(
            string certificateName,
            out string normalizedCertificateName)
        {
            normalizedCertificateName = "";
            if (string.IsNullOrWhiteSpace(certificateName))
            {
                return false;
            }

            string candidate = certificateName.Trim().TrimEnd('.');
            try
            {
                if (candidate.StartsWith("*.", StringComparison.Ordinal))
                {
                    IdnMapping idn = new IdnMapping();
                    string suffix = candidate.Substring(2);
                    normalizedCertificateName =
                        "*." + idn.GetAscii(suffix).ToLowerInvariant();
                }
                else
                {
                    IdnMapping idn = new IdnMapping();
                    normalizedCertificateName =
                        idn.GetAscii(candidate).ToLowerInvariant();
                }
            }
            catch (ArgumentException)
            {
                return false;
            }

            return true;
        }

        private bool IsValidLeftMostWildcard(string certificateName)
        {
            if (string.IsNullOrWhiteSpace(certificateName) ||
                !certificateName.StartsWith("*.", StringComparison.Ordinal))
            {
                return false;
            }

            if (certificateName.IndexOf('*', 1) >= 0)
            {
                return false;
            }

            string suffix = certificateName.Substring(2);
            if (!IsValidDnsHostname(suffix))
            {
                return false;
            }

            string[] suffixLabels = suffix.Split('.');
            return suffixLabels.Length >= 2;
        }

        private bool WildcardMatches(
            string normalizedHost,
            string wildcardName)
        {
            string suffix = wildcardName.Substring(2);
            if (!normalizedHost.EndsWith(
                    "." + suffix,
                    StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            string prefix = normalizedHost.Substring(
                0,
                normalizedHost.Length - suffix.Length - 1);
            return prefix.Length > 0 &&
                   prefix.IndexOf('.') < 0 &&
                   IsValidDnsLabel(prefix);
        }

        private string GetSubjectCommonName(X509Certificate2 certificate)
        {
            string dnsName = certificate.GetNameInfo(X509NameType.DnsName, false);
            if (!string.IsNullOrWhiteSpace(dnsName))
            {
                return dnsName.Trim();
            }

            string simpleName = certificate.GetNameInfo(X509NameType.SimpleName, false);
            return string.IsNullOrWhiteSpace(simpleName)
                ? ""
                : simpleName.Trim();
        }

        private void AppendHostnameDetail(
            StringBuilder details,
            HostnameValidationResult result,
            string certificateNames)
        {
            details.AppendLine("Expected Hostname: " + Safe(result.ExpectedHostname));
            details.AppendLine("Certificate DNS Names: " + Safe(certificateNames));
            details.AppendLine("Hostname Source: " + Safe(result.Source));
            details.AppendLine("Matched Certificate Name: " + Safe(result.MatchedName));
            details.AppendLine("Hostname Result: " + GetHostnameResultText(result));
        }

        private string GetHostnameResultText(HostnameValidationResult result)
        {
            if ("PASS".Equals(result.Status, StringComparison.OrdinalIgnoreCase))
            {
                return "MATCH";
            }

            if ("SKIPPED".Equals(result.Status, StringComparison.OrdinalIgnoreCase))
            {
                return "SKIPPED";
            }

            return "MISMATCH";
        }

        private RevocationEndpointInfo ExtractRevocationEndpointInfo(
            X509Certificate2 certificate)
        {
            RevocationEndpointInfo info = new RevocationEndpointInfo();
            X509Extension cdpExtension =
                FindExtension(certificate, CrlDistributionPointsOid);
            X509Extension aiaExtension =
                FindExtension(certificate, AuthorityInformationAccessOid);

            info.CrlDistributionPointsPresent = cdpExtension != null;
            info.AuthorityInformationAccessPresent = aiaExtension != null;

            if (cdpExtension != null)
            {
                bool parseFailed;
                List<string> urls = ExtractUriGeneralNames(
                    cdpExtension.RawData,
                    out parseFailed);
                info.CrlDistributionPointUrls.AddRange(urls);
                info.CrlDistributionPointsParseFailed = parseFailed;
                if (parseFailed)
                {
                    GuiLogMessage(
                        "CRL Distribution Points extension is present, but the endpoint URI parser could not fully parse it.",
                        NotificationLevel.Warning);
                }
            }

            if (aiaExtension != null)
            {
                bool parseFailed;
                ExtractAuthorityInformationAccessUris(
                    aiaExtension.RawData,
                    info,
                    out parseFailed);
                info.AuthorityInformationAccessParseFailed = parseFailed;
                if (parseFailed)
                {
                    GuiLogMessage(
                        "Authority Information Access extension is present, but the endpoint URI parser could not fully parse it.",
                        NotificationLevel.Warning);
                }
            }

            return info;
        }

        private void AppendRevocationEndpointDetail(
            StringBuilder details,
            RevocationEndpointInfo endpointInfo)
        {
            details.AppendLine("Revocation Information");
            details.AppendLine("CRL Distribution Points:");
            AppendListLines(details, endpointInfo.CrlDistributionPointUrls);
            if (endpointInfo.CrlDistributionPointsParseFailed)
            {
                details.AppendLine("Parsing Status: Present, unable to parse");
            }

            details.AppendLine("OCSP:");
            AppendListLines(details, endpointInfo.OcspUrls);
            details.AppendLine("CA Issuers:");
            AppendListLines(details, endpointInfo.CaIssuersUrls);
            if (endpointInfo.AuthorityInformationAccessParseFailed)
            {
                details.AppendLine("Authority Information Access Parsing Status: Present, unable to parse");
            }
        }

        private void AppendListLines(StringBuilder builder, List<string> values)
        {
            if (values == null || values.Count == 0)
            {
                builder.AppendLine("Not Present");
                return;
            }

            foreach (string value in values)
            {
                builder.AppendLine("- " + value);
            }
        }

        private X509Extension FindExtension(
            X509Certificate2 certificate,
            string oid)
        {
            foreach (X509Extension extension in certificate.Extensions)
            {
                if (extension.Oid != null &&
                    string.Equals(extension.Oid.Value, oid, StringComparison.OrdinalIgnoreCase))
                {
                    return extension;
                }
            }

            return null;
        }

        private List<string> ExtractUriGeneralNames(
            byte[] rawData,
            out bool parseFailed)
        {
            List<string> urls = new List<string>();
            parseFailed = false;

            if (rawData == null || rawData.Length == 0)
            {
                parseFailed = true;
                return urls;
            }

            try
            {
                int offset = 0;
                ScanDerForUriGeneralNames(rawData, ref offset, rawData.Length, urls);
                if (offset != rawData.Length)
                {
                    parseFailed = true;
                }
            }
            catch (ArgumentException)
            {
                parseFailed = true;
            }

            return urls;
        }

        private void ExtractAuthorityInformationAccessUris(
            byte[] rawData,
            RevocationEndpointInfo info,
            out bool parseFailed)
        {
            parseFailed = false;

            if (rawData == null || rawData.Length == 0)
            {
                parseFailed = true;
                return;
            }

            try
            {
                int offset = 0;
                int tag;
                int contentOffset;
                int contentLength;
                if (!TryReadDerElement(
                        rawData,
                        ref offset,
                        rawData.Length,
                        out tag,
                        out contentOffset,
                        out contentLength) ||
                    tag != 0x30 ||
                    offset != rawData.Length)
                {
                    parseFailed = true;
                    return;
                }

                int accessOffset = contentOffset;
                int accessEnd = contentOffset + contentLength;
                while (accessOffset < accessEnd)
                {
                    int accessTag;
                    int accessContentOffset;
                    int accessContentLength;
                    if (!TryReadDerElement(
                            rawData,
                            ref accessOffset,
                            accessEnd,
                            out accessTag,
                            out accessContentOffset,
                            out accessContentLength) ||
                        accessTag != 0x30)
                    {
                        parseFailed = true;
                        return;
                    }

                    ParseAccessDescription(
                        rawData,
                        accessContentOffset,
                        accessContentOffset + accessContentLength,
                        info,
                        ref parseFailed);
                }
            }
            catch (ArgumentException)
            {
                parseFailed = true;
            }
        }

        private void ParseAccessDescription(
            byte[] data,
            int start,
            int end,
            RevocationEndpointInfo info,
            ref bool parseFailed)
        {
            int offset = start;
            int oidTag;
            int oidContentOffset;
            int oidContentLength;
            if (!TryReadDerElement(
                    data,
                    ref offset,
                    end,
                    out oidTag,
                    out oidContentOffset,
                    out oidContentLength) ||
                oidTag != 0x06)
            {
                parseFailed = true;
                return;
            }

            string accessMethod = DecodeOid(
                data,
                oidContentOffset,
                oidContentLength);
            List<string> urls = new List<string>();
            ScanDerForUriGeneralNames(data, ref offset, end, urls);

            if (ServerSafeEquals(accessMethod, "1.3.6.1.5.5.7.48.1"))
            {
                AddUniqueUrls(info.OcspUrls, urls);
            }
            else if (ServerSafeEquals(accessMethod, "1.3.6.1.5.5.7.48.2"))
            {
                AddUniqueUrls(info.CaIssuersUrls, urls);
            }
        }

        private bool ServerSafeEquals(string left, string right)
        {
            return string.Equals(left, right, StringComparison.Ordinal);
        }

        private void AddUniqueUrls(List<string> target, List<string> urls)
        {
            foreach (string url in urls)
            {
                if (!target.Contains(url))
                {
                    target.Add(url);
                }
            }
        }

        private void ScanDerForUriGeneralNames(
            byte[] data,
            ref int offset,
            int end,
            List<string> urls)
        {
            while (offset < end)
            {
                int tag;
                int contentOffset;
                int contentLength;
                if (!TryReadDerElement(
                        data,
                        ref offset,
                        end,
                        out tag,
                        out contentOffset,
                        out contentLength))
                {
                    throw new ArgumentException("Malformed DER element.");
                }

                if (tag == 0x86)
                {
                    string uri = Encoding.ASCII.GetString(
                        data,
                        contentOffset,
                        contentLength);
                    if (!string.IsNullOrWhiteSpace(uri) &&
                        !urls.Contains(uri))
                    {
                        urls.Add(uri);
                    }
                }
                else if ((tag & 0x20) != 0)
                {
                    int nestedOffset = contentOffset;
                    ScanDerForUriGeneralNames(
                        data,
                        ref nestedOffset,
                        contentOffset + contentLength,
                        urls);
                }
            }
        }

        private bool TryReadDerElement(
            byte[] data,
            ref int offset,
            int end,
            out int tag,
            out int contentOffset,
            out int contentLength)
        {
            tag = 0;
            contentOffset = 0;
            contentLength = 0;

            if (data == null || offset >= end)
            {
                return false;
            }

            tag = data[offset++];
            if ((tag & 0x1F) == 0x1F)
            {
                return false;
            }

            if (offset >= end)
            {
                return false;
            }

            int firstLengthByte = data[offset++];
            if ((firstLengthByte & 0x80) == 0)
            {
                contentLength = firstLengthByte;
            }
            else
            {
                int lengthByteCount = firstLengthByte & 0x7F;
                if (lengthByteCount == 0 ||
                    lengthByteCount > 4 ||
                    offset + lengthByteCount > end)
                {
                    return false;
                }

                int length = 0;
                for (int i = 0; i < lengthByteCount; i++)
                {
                    length = (length << 8) | data[offset++];
                }

                contentLength = length;
            }

            if (contentLength < 0 || offset + contentLength > end)
            {
                return false;
            }

            contentOffset = offset;
            offset += contentLength;
            return true;
        }

        private string DecodeOid(
            byte[] data,
            int offset,
            int length)
        {
            if (data == null || length <= 0)
            {
                return "";
            }

            int end = offset + length;
            int first = data[offset++];
            StringBuilder builder = new StringBuilder();
            builder.Append(first / 40);
            builder.Append(".");
            builder.Append(first % 40);

            long value = 0;
            while (offset < end)
            {
                byte b = data[offset++];
                value = (value << 7) | ((long)b & 0x7FL);
                if ((b & 0x80) == 0)
                {
                    builder.Append(".");
                    builder.Append(value);
                    value = 0;
                }
            }

            return builder.ToString();
        }

        private string BuildCertificateSummary(
            X509Certificate2 certificate,
            RevocationEndpointInfo endpointInfo)
        {
            StringBuilder builder = new StringBuilder();
            builder.AppendLine("Subject: " + Safe(certificate.Subject));
            builder.AppendLine("Issuer: " + Safe(certificate.Issuer));
            builder.AppendLine("Serial Number: " + Safe(certificate.SerialNumber));
            builder.AppendLine("Not Before: " + certificate.NotBefore.ToUniversalTime().ToString("u"));
            builder.AppendLine("Not After: " + certificate.NotAfter.ToUniversalTime().ToString("u"));
            builder.AppendLine("Signature Algorithm: " + Safe(certificate.SignatureAlgorithm.FriendlyName));
            builder.AppendLine("Public Key Algorithm: " + Safe(certificate.PublicKey.Oid.FriendlyName));
            builder.AppendLine("Thumbprint: " + Safe(certificate.Thumbprint));
            builder.AppendLine("Version: " + certificate.Version);
            builder.AppendLine("Extensions Count: " + certificate.Extensions.Count);

            if (settings.ShowExtensions)
            {
                X509KeyUsageExtension keyUsage = FindKeyUsage(certificate);
                if (keyUsage != null)
                {
                    builder.AppendLine("Key Usage: " + keyUsage.KeyUsages);
                }

                X509EnhancedKeyUsageExtension eku =
                    FindEnhancedKeyUsage(certificate);
                if (eku != null)
                {
                    builder.AppendLine("Extended Key Usage: " + BuildEnhancedKeyUsageText(eku));
                }

                builder.AppendLine("Subject Alternative Name: " + GetSubjectAlternativeNameText(certificate));
            }

            builder.AppendLine("CRL Distribution Points:");
            AppendListLines(builder, endpointInfo.CrlDistributionPointUrls);
            if (endpointInfo.CrlDistributionPointsParseFailed)
            {
                builder.AppendLine("Parsing Status: Present, unable to parse");
            }

            builder.AppendLine("OCSP:");
            AppendListLines(builder, endpointInfo.OcspUrls);
            builder.AppendLine("CA Issuers:");
            AppendListLines(builder, endpointInfo.CaIssuersUrls);
            if (endpointInfo.AuthorityInformationAccessParseFailed)
            {
                builder.AppendLine("Authority Information Access Parsing Status: Present, unable to parse");
            }

            return builder.ToString().TrimEnd();
        }

        private string BuildChainSummary(X509Chain chain)
        {
            StringBuilder builder = new StringBuilder();
            builder.AppendLine("Chain Build Result: " + (chain.ChainStatus.Length == 0 ? "No chain errors reported" : BuildChainStatusText(chain)));

            if (!settings.ShowChainDetails)
            {
                return builder.ToString().TrimEnd();
            }

            for (int i = 0; i < chain.ChainElements.Count; i++)
            {
                X509ChainElement element = chain.ChainElements[i];
                string role = i == 0
                    ? "Leaf Certificate"
                    : (i == chain.ChainElements.Count - 1 ? "Root CA" : "Intermediate CA");
                builder.AppendLine(role);
                builder.AppendLine("Subject: " + Safe(element.Certificate.Subject));
                builder.AppendLine("Issuer: " + Safe(element.Certificate.Issuer));
                builder.AppendLine("Thumbprint: " + Safe(element.Certificate.Thumbprint));
                if (i < chain.ChainElements.Count - 1)
                {
                    builder.AppendLine("->");
                }
            }

            return builder.ToString().TrimEnd();
        }

        private string BuildChainStatusText(X509Chain chain)
        {
            return BuildChainStatusText(chain, true);
        }

        private string BuildChainStatusText(X509Chain chain, bool includeRevocationStatuses)
        {
            StringBuilder builder = new StringBuilder();
            foreach (X509ChainStatus status in chain.ChainStatus)
            {
                if (!includeRevocationStatuses && IsRevocationStatus(status.Status))
                {
                    continue;
                }

                string text = status.Status.ToString();
                if (!string.IsNullOrWhiteSpace(status.StatusInformation))
                {
                    text += " (" + status.StatusInformation.Trim() + ")";
                }

                AppendCommaSeparated(builder, text);
            }

            if (builder.Length == 0)
            {
                return includeRevocationStatuses ? "No chain errors reported" : "";
            }

            return builder.ToString();
        }

        private string BuildDetail(StringBuilder details, string finalResult)
        {
            StringBuilder builder = new StringBuilder();
            if ("VALID".Equals(finalResult, StringComparison.OrdinalIgnoreCase))
            {
                builder.AppendLine("Standard X.509 certificate validation succeeded.");
            }
            else if ("UNKNOWN".Equals(finalResult, StringComparison.OrdinalIgnoreCase))
            {
                builder.AppendLine("Standard X.509 certificate validation is inconclusive.");
            }
            else
            {
                builder.AppendLine("Standard X.509 certificate validation failed.");
            }

            if (details.Length > 0)
            {
                builder.AppendLine(details.ToString().TrimEnd());
            }

            return builder.ToString().TrimEnd();
        }

        private string DetermineFinalResult(
            bool finalOk,
            ChainValidationResult chainResult,
            bool validityOk,
            bool keyUsageOk,
            bool ekuOk,
            HostnameValidationResult hostnameResult)
        {
            if (finalOk)
            {
                return "VALID";
            }

            if (chainResult != null &&
                chainResult.IsValidForFinalResult &&
                chainResult.Revocation != null &&
                "UNKNOWN".Equals(chainResult.Revocation.Result, StringComparison.OrdinalIgnoreCase) &&
                validityOk &&
                keyUsageOk &&
                ekuOk &&
                hostnameResult.IsValidForFinalResult)
            {
                return "UNKNOWN";
            }

            return "INVALID";
        }

        private bool HasExtension(X509Certificate2 certificate, string oid)
        {
            foreach (X509Extension extension in certificate.Extensions)
            {
                if (extension.Oid != null &&
                    string.Equals(extension.Oid.Value, oid, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }

            return false;
        }

        private string NormalizeSingleLine(string value)
        {
            if (string.IsNullOrWhiteSpace(value))
            {
                return "-";
            }

            return value.Replace("\r", " ").Replace("\n", " ").Trim();
        }

        private void AppendCommaSeparated(StringBuilder builder, string value)
        {
            if (string.IsNullOrWhiteSpace(value))
            {
                return;
            }

            if (builder.Length > 0)
            {
                builder.Append(", ");
            }

            builder.Append(value.Trim());
        }

        private void ResetOutputs()
        {
            Result = "UNVERIFIED";
            Detail = "";
            ValidationChecklist = "";
            CertificateSummary = "";
            ChainSummary = "";
        }

        private void UpdatePresentation(
            string subject,
            string issuer,
            string serial,
            string validity,
            string signatureAlgorithm,
            string publicKeyAlgorithm)
        {
            UpdatePresentation(
                subject,
                issuer,
                serial,
                validity,
                signatureAlgorithm,
                publicKeyAlgorithm,
                CreateSkippedRevocationResult(),
                new RevocationEndpointInfo(),
                new HostnameValidationResult
                {
                    ExpectedHostname = "-",
                    MatchedName = "-",
                    Source = "-",
                    Status = "SKIPPED",
                    IsValidForFinalResult = true
                });
        }

        private void UpdatePresentation(
            string subject,
            string issuer,
            string serial,
            string validity,
            string signatureAlgorithm,
            string publicKeyAlgorithm,
            RevocationValidationResult revocationResult,
            RevocationEndpointInfo endpointInfo,
            HostnameValidationResult hostnameResult)
        {
            presentation.UpdateDisplay(
                Result,
                subject,
                issuer,
                serial,
                validity,
                signatureAlgorithm,
                publicKeyAlgorithm,
                ValidationChecklist,
                revocationResult.Mode,
                revocationResult.Result,
                revocationResult.Status,
                BuildEndpointDisplayText(endpointInfo.CrlDistributionPointUrls, endpointInfo.CrlDistributionPointsParseFailed),
                BuildEndpointDisplayText(endpointInfo.OcspUrls, endpointInfo.AuthorityInformationAccessParseFailed),
                BuildEndpointDisplayText(endpointInfo.CaIssuersUrls, endpointInfo.AuthorityInformationAccessParseFailed),
                hostnameResult.ExpectedHostname,
                hostnameResult.MatchedName,
                hostnameResult.Source,
                hostnameResult.Status);
        }

        private string Safe(string value)
        {
            return string.IsNullOrWhiteSpace(value)
                ? "-"
                : value.Trim();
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

        private string BuildEndpointDisplayText(
            List<string> urls,
            bool parseFailed)
        {
            if (parseFailed)
            {
                return "Present, unable to parse";
            }

            if (urls == null || urls.Count == 0)
            {
                return "Not Present";
            }

            StringBuilder builder = new StringBuilder();
            for (int i = 0; i < urls.Count; i++)
            {
                if (i > 0)
                {
                    builder.AppendLine();
                }

                builder.Append(urls[i]);
            }

            return builder.ToString();
        }

        private class HostnameValidationResult
        {
            public string ExpectedHostname { get; set; }
            public string MatchedName { get; set; }
            public string Source { get; set; }
            public string Status { get; set; }
            public bool IsValidForFinalResult { get; set; }
        }

        private class RevocationValidationResult
        {
            public string Mode { get; set; }
            public string Result { get; set; }
            public string Status { get; set; }
            public bool IsValidForFinalResult { get; set; }
        }

        private class ChainValidationResult
        {
            public bool IsValidForFinalResult { get; set; }
            public RevocationValidationResult Revocation { get; set; }
        }

        private class RevocationEndpointInfo
        {
            public RevocationEndpointInfo()
            {
                CrlDistributionPointUrls = new List<string>();
                OcspUrls = new List<string>();
                CaIssuersUrls = new List<string>();
            }

            public bool CrlDistributionPointsPresent { get; set; }
            public bool CrlDistributionPointsParseFailed { get; set; }
            public bool AuthorityInformationAccessPresent { get; set; }
            public bool AuthorityInformationAccessParseFailed { get; set; }
            public List<string> CrlDistributionPointUrls { get; private set; }
            public List<string> OcspUrls { get; private set; }
            public List<string> CaIssuersUrls { get; private set; }
        }

        public ISettings Settings { get { return settings; } }
        public UserControl Presentation { get { return presentation; } }

        public event StatusChangedEventHandler OnPluginStatusChanged;
        public event GuiLogNotificationEventHandler OnGuiLogNotificationOccured;
        public event PluginProgressChangedEventHandler OnPluginProgressChanged;
        public event PropertyChangedEventHandler PropertyChanged;

        public void Stop() { }
        public void Initialize() { }
        public void Dispose() { }
        public void PreExecution() { }
        public void PostExecution() { }

        private void OnPropertyChanged(string name)
        {
            if (PropertyChanged != null)
            {
                PropertyChanged(this, new PropertyChangedEventArgs(name));
            }
        }
    }
}
