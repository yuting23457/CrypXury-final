using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.X509;
using System;
using System.ComponentModel;
using System.Text;
using System.Windows.Controls;

namespace CrypTool.Plugins.PKIStandardCRLVerify
{
    [PluginInfo(
        "PKI Standard CRL Verify",
        "Verify a standard X.509 certificate against a standard X.509 CRL",
        "PKIStandardCRLVerify/userdoc.xml",
        new[] { "CrypWin/images/default.png" })]
    [ComponentCategory(ComponentCategory.Protocols)]
    public class PKIStandardCRLVerify : ICrypComponent
    {
        private readonly PKIStandardCRLVerifySettings settings =
            new PKIStandardCRLVerifySettings();
        private readonly PKIStandardCRLVerifyPresentation presentation =
            new PKIStandardCRLVerifyPresentation();

        private string certificateDerBase64;
        private string standardCrlDerBase64;
        private string issuerCaCertificateDerBase64;
        private string result;
        private string detail;
        private string validationChecklist;
        private string crlVerificationSummary;
        private string revocationStatus;
        private string revocationReason;
        private string revocationDate;

        [PropertyInfo(Direction.InputData, "X.509 Certificate DER Base64", "Standard X.509 certificate encoded as DER Base64", true)]
        public string Certificate
        {
            get { return certificateDerBase64; }
            set { certificateDerBase64 = value; }
        }

        [PropertyInfo(Direction.InputData, "X.509 CRL DER Base64", "Standard X.509 CRL encoded as DER Base64", true)]
        public string StandardCRL
        {
            get { return standardCrlDerBase64; }
            set { standardCrlDerBase64 = value; }
        }

        [PropertyInfo(Direction.InputData, "Issuer CA Certificate DER Base64", "Issuer CA certificate encoded as DER Base64 for CRL signature verification", false)]
        public string IssuerCACertificate
        {
            get { return issuerCaCertificateDerBase64; }
            set { issuerCaCertificateDerBase64 = value; }
        }

        [PropertyInfo(Direction.OutputData, "Result", "GOOD, REVOKED, INVALID CRL, or UNKNOWN", false)]
        public string Result
        {
            get { return result; }
            private set
            {
                result = value;
                OnPropertyChanged("Result");
            }
        }

        [PropertyInfo(Direction.OutputData, "Detail", "Detailed CRL verification result", false)]
        public string Detail
        {
            get { return detail; }
            private set
            {
                detail = value;
                OnPropertyChanged("Detail");
            }
        }

        [PropertyInfo(Direction.OutputData, "Validation Checklist", "Step-by-step CRL validation checklist", false)]
        public string ValidationChecklist
        {
            get { return validationChecklist; }
            private set
            {
                validationChecklist = value;
                OnPropertyChanged("ValidationChecklist");
            }
        }

        [PropertyInfo(Direction.OutputData, "CRL Verification Summary", "Summary of CRL issuer, validity, signature, and serial lookup", false)]
        public string CRLVerificationSummary
        {
            get { return crlVerificationSummary; }
            private set
            {
                crlVerificationSummary = value;
                OnPropertyChanged("CRLVerificationSummary");
            }
        }

        [PropertyInfo(Direction.OutputData, "Revocation Status", "GOOD, REVOKED, UNKNOWN, or INVALID CRL", false)]
        public string RevocationStatus
        {
            get { return revocationStatus; }
            private set
            {
                revocationStatus = value;
                OnPropertyChanged("RevocationStatus");
            }
        }

        [PropertyInfo(Direction.OutputData, "Revocation Reason", "CRL entry reason code if the certificate is revoked", false)]
        public string RevocationReason
        {
            get { return revocationReason; }
            private set
            {
                revocationReason = value;
                OnPropertyChanged("RevocationReason");
            }
        }

        [PropertyInfo(Direction.OutputData, "Revocation Date", "CRL entry revocation date if the certificate is revoked", false)]
        public string RevocationDate
        {
            get { return revocationDate; }
            private set
            {
                revocationDate = value;
                OnPropertyChanged("RevocationDate");
            }
        }

        public void Execute()
        {
            ResetOutputs();
            UpdatePresentation("-", "-", "-", "-", "-", "-", "-", "-");

            StringBuilder checklist = new StringBuilder();
            StringBuilder details = new StringBuilder();
            checklist.AppendLine("STANDARD X.509 CRL VERIFICATION");

            X509Certificate certificate;
            string certificateMessage;
            if (!TryParseCertificate(
                    Certificate,
                    out certificate,
                    out certificateMessage))
            {
                checklist.AppendLine("[FAIL] Certificate format - " + certificateMessage);
                Finish("UNKNOWN", "UNKNOWN", "-", "-", checklist, details, "Certificate parsing failed.");
                return;
            }

            checklist.AppendLine("[OK] Certificate format");

            X509Crl crl;
            string crlMessage;
            if (!TryParseCrl(StandardCRL, out crl, out crlMessage))
            {
                checklist.AppendLine("[FAIL] CRL format - " + crlMessage);
                Finish("INVALID CRL", "INVALID CRL", "-", "-", checklist, details, "CRL parsing failed.", certificate, null, null, "-");
                return;
            }

            checklist.AppendLine("[OK] CRL format");

            if (!IsIssuerMatch(certificate.IssuerDN, crl.IssuerDN))
            {
                checklist.AppendLine("[FAIL] CRL issuer - does not match certificate issuer");
                details.AppendLine("Certificate Issuer: " + Safe(certificate.IssuerDN == null ? "" : certificate.IssuerDN.ToString()));
                details.AppendLine("CRL Issuer: " + Safe(crl.IssuerDN == null ? "" : crl.IssuerDN.ToString()));
                Finish("INVALID CRL", "INVALID CRL", "-", "-", checklist, details, "CRL issuer mismatch.", certificate, crl, null, "-");
                return;
            }

            checklist.AppendLine("[OK] CRL issuer");

            CrlValidityResult validity = CheckCrlValidity(crl);
            checklist.AppendLine(validity.ChecklistLine);
            details.AppendLine(validity.DetailLine);
            if (!validity.Acceptable)
            {
                Finish("UNKNOWN", "UNKNOWN", "-", "-", checklist, details, validity.DetailLine, certificate, crl, null, "-");
                return;
            }

            X509Certificate issuerCaCertificate;
            string issuerCaMessage;
            if (!TryParseIssuerCaCertificate(
                    IssuerCACertificate,
                    out issuerCaCertificate,
                    out issuerCaMessage))
            {
                checklist.AppendLine("[UNKNOWN] Issuer CA certificate - " + issuerCaMessage);
                checklist.AppendLine("[UNKNOWN] CRL signature - not verified");
                details.AppendLine("Issuer CA Certificate: " + issuerCaMessage);
                Finish("UNKNOWN", "UNKNOWN", "-", "-", checklist, details, "CRL signature was not verified because the issuer CA certificate is unavailable.", certificate, crl, null, "NOT VERIFIED");
                return;
            }

            CaCertificateValidationResult caValidation =
                ValidateIssuerCaCertificate(issuerCaCertificate, crl);
            checklist.AppendLine(caValidation.ChecklistLine);
            details.AppendLine(caValidation.DetailLine);
            if (!caValidation.Acceptable)
            {
                Finish("INVALID CRL", "INVALID CRL", "-", "-", checklist, details, caValidation.DetailLine, certificate, crl, issuerCaCertificate, "NOT VERIFIED");
                return;
            }

            string signatureStatus;
            if (!VerifyCrlSignature(crl, issuerCaCertificate, out signatureStatus))
            {
                checklist.AppendLine("[FAIL] CRL signature");
                details.AppendLine("CRL Signature: " + signatureStatus);
                Finish("INVALID CRL", "INVALID CRL", "-", "-", checklist, details, "CRL signature verification failed.", certificate, crl, issuerCaCertificate, "FAIL");
                return;
            }

            checklist.AppendLine("[OK] CRL signature");

            X509CrlEntry revokedEntry =
                crl.GetRevokedCertificate(certificate.SerialNumber);
            if (revokedEntry == null)
            {
                checklist.AppendLine("[OK] Serial lookup - certificate not present in CRL");
                checklist.AppendLine("Result: GOOD");
                Finish("GOOD", "GOOD", "-", "-", checklist, details, "Certificate serial is not present in this verified CRL.", certificate, crl, issuerCaCertificate, "PASS");
                return;
            }

            string reason = GetReasonCodeText(revokedEntry);
            string date = revokedEntry.RevocationDate.ToUniversalTime().ToString("u");
            checklist.AppendLine("[FAIL] Serial lookup - certificate found in CRL");
            checklist.AppendLine("[FAIL] Certificate revoked");
            checklist.AppendLine("Reason: " + reason);
            checklist.AppendLine("Result: REVOKED");
            Finish("REVOKED", "REVOKED", reason, date, checklist, details, "Certificate serial is present in this verified CRL.", certificate, crl, issuerCaCertificate, "PASS");
        }

        private bool TryParseCertificate(
            string base64,
            out X509Certificate certificate,
            out string message)
        {
            certificate = null;
            message = "";

            if (string.IsNullOrWhiteSpace(base64))
            {
                message = "no X.509 certificate DER Base64 input";
                return false;
            }

            byte[] derBytes;
            try
            {
                derBytes = Convert.FromBase64String(base64.Trim());
            }
            catch (FormatException ex)
            {
                message = "certificate input is not valid Base64: " + ex.Message;
                return false;
            }

            try
            {
                certificate = new X509CertificateParser().ReadCertificate(derBytes);
                if (certificate == null)
                {
                    message = "decoded bytes are not a certificate.";
                    return false;
                }

                message = "certificate parsed.";
                return true;
            }
            catch (Exception ex)
            {
                message = "decoded bytes are not a valid X.509 certificate: " + ex.Message;
                return false;
            }
        }

        private bool TryParseCrl(
            string base64,
            out X509Crl crl,
            out string message)
        {
            crl = null;
            message = "";

            if (string.IsNullOrWhiteSpace(base64))
            {
                message = "no X.509 CRL DER Base64 input";
                return false;
            }

            byte[] derBytes;
            try
            {
                derBytes = Convert.FromBase64String(base64.Trim());
            }
            catch (FormatException ex)
            {
                message = "CRL input is not valid Base64: " + ex.Message;
                return false;
            }

            try
            {
                crl = new X509CrlParser().ReadCrl(derBytes);
                if (crl == null)
                {
                    message = "decoded bytes are not a CRL.";
                    return false;
                }

                message = "CRL parsed.";
                return true;
            }
            catch (Exception ex)
            {
                message = "decoded bytes are not a valid X.509 CRL: " + ex.Message;
                return false;
            }
        }

        private bool TryParseIssuerCaCertificate(
            string base64,
            out X509Certificate certificate,
            out string message)
        {
            certificate = null;
            message = "";

            if (string.IsNullOrWhiteSpace(base64))
            {
                message = "missing issuer CA certificate";
                return false;
            }

            byte[] derBytes;
            try
            {
                derBytes = Convert.FromBase64String(base64.Trim());
            }
            catch (FormatException ex)
            {
                message = "issuer CA certificate input is not valid Base64: " + ex.Message;
                return false;
            }

            try
            {
                certificate = new X509CertificateParser().ReadCertificate(derBytes);
                if (certificate == null)
                {
                    message = "decoded bytes are not an issuer CA certificate.";
                    return false;
                }

                message = "issuer CA certificate parsed.";
                return true;
            }
            catch (Exception ex)
            {
                message = "decoded bytes are not a valid issuer CA certificate: " + ex.Message;
                return false;
            }
        }

        private bool IsIssuerMatch(X509Name certificateIssuer, X509Name crlIssuer)
        {
            if (certificateIssuer == null || crlIssuer == null)
            {
                return false;
            }

            return certificateIssuer.Equivalent(crlIssuer);
        }

        private CrlValidityResult CheckCrlValidity(X509Crl crl)
        {
            DateTime now = DateTime.UtcNow;
            DateTime thisUpdateUtc = crl.ThisUpdate.ToUniversalTime();
            if (thisUpdateUtc > now)
            {
                return new CrlValidityResult
                {
                    Acceptable = false,
                    ChecklistLine = "[FAIL] CRL validity - not yet valid",
                    DetailLine = "CRL is not valid before " + thisUpdateUtc.ToString("u")
                };
            }

            if (crl.NextUpdate.HasValue)
            {
                DateTime nextUpdateUtc =
                    crl.NextUpdate.Value.ToUniversalTime();
                if (now > nextUpdateUtc)
                {
                    return new CrlValidityResult
                    {
                        Acceptable = false,
                        ChecklistLine = "[FAIL] CRL validity - CRL expired",
                        DetailLine = "CRL expired at " + nextUpdateUtc.ToString("u")
                    };
                }
            }

            return new CrlValidityResult
            {
                Acceptable = true,
                ChecklistLine = "[OK] CRL validity",
                DetailLine = "CRL validity is acceptable."
            };
        }

        private CaCertificateValidationResult ValidateIssuerCaCertificate(
            X509Certificate issuerCaCertificate,
            X509Crl crl)
        {
            if (issuerCaCertificate == null)
            {
                return new CaCertificateValidationResult
                {
                    Acceptable = false,
                    ChecklistLine = "[UNKNOWN] Issuer CA certificate - missing",
                    DetailLine = "Issuer CA certificate is missing."
                };
            }

            if (!IsIssuerMatch(issuerCaCertificate.SubjectDN, crl.IssuerDN))
            {
                return new CaCertificateValidationResult
                {
                    Acceptable = false,
                    ChecklistLine = "[FAIL] Issuer CA certificate - subject does not match CRL issuer",
                    DetailLine = "Issuer CA Subject: " + Safe(issuerCaCertificate.SubjectDN == null ? "" : issuerCaCertificate.SubjectDN.ToString())
                };
            }

            int basicConstraints = issuerCaCertificate.GetBasicConstraints();
            if (basicConstraints < 0)
            {
                return new CaCertificateValidationResult
                {
                    Acceptable = false,
                    ChecklistLine = "[FAIL] Issuer CA certificate - Basic Constraints is not CA=true",
                    DetailLine = "Issuer CA certificate explicitly does not identify itself as a CA."
                };
            }

            bool[] keyUsage = issuerCaCertificate.GetKeyUsage();
            if (keyUsage != null)
            {
                bool crlSignAllowed =
                    keyUsage.Length > 6 && keyUsage[6];
                if (!crlSignAllowed)
                {
                    return new CaCertificateValidationResult
                    {
                        Acceptable = false,
                        ChecklistLine = "[FAIL] Issuer CA certificate - Key Usage does not allow CRL Sign",
                        DetailLine = "Issuer CA certificate Key Usage extension is present and CRL Sign is not set."
                    };
                }
            }

            return new CaCertificateValidationResult
            {
                Acceptable = true,
                ChecklistLine = "[OK] Issuer CA certificate",
                DetailLine = keyUsage == null
                    ? "Issuer CA certificate accepted. Key Usage extension is not present, so CRL Sign was not enforced."
                    : "Issuer CA certificate subject, Basic Constraints, and CRL Sign key usage are acceptable."
            };
        }

        private bool VerifyCrlSignature(
            X509Crl crl,
            X509Certificate issuerCaCertificate,
            out string status)
        {
            status = "";

            try
            {
                crl.Verify(issuerCaCertificate.GetPublicKey());
                status = "CRL signature verified with issuer CA public key.";
                return true;
            }
            catch (Exception ex)
            {
                status = ex.Message;
                return false;
            }
        }

        private string GetReasonCodeText(X509CrlEntry entry)
        {
            try
            {
                X509Extension extension =
                    entry.GetExtension(X509Extensions.ReasonCode);
                if (extension == null)
                {
                    return "Unspecified / Not provided";
                }

                Asn1Object parsedValue = extension.GetParsedValue();
                CrlReason reason = parsedValue as CrlReason;
                if (reason != null)
                {
                    return MapReasonCode(reason.IntValueExact);
                }

                DerEnumerated enumerated = parsedValue as DerEnumerated;
                if (enumerated != null)
                {
                    return MapReasonCode(enumerated.IntValueExact);
                }

                return "Present, unable to parse";
            }
            catch (Exception)
            {
                return "Present, unable to parse";
            }
        }

        private string MapReasonCode(int reason)
        {
            switch (reason)
            {
                case 0:
                    return "Unspecified";
                case 1:
                    return "Key Compromise";
                case 2:
                    return "CA Compromise";
                case 3:
                    return "Affiliation Changed";
                case 4:
                    return "Superseded";
                case 5:
                    return "Cessation Of Operation";
                case 6:
                    return "Certificate Hold";
                case 8:
                    return "Remove From CRL";
                case 9:
                    return "Privilege Withdrawn";
                case 10:
                    return "AA Compromise";
                default:
                    return "Unknown Reason Code (" + reason + ")";
            }
        }

        private string GetCrlNumber(X509Crl crl)
        {
            try
            {
                X509Extension extension =
                    crl.GetExtension(X509Extensions.CrlNumber);
                if (extension == null)
                {
                    return "Not Present";
                }

                DerInteger integer =
                    extension.GetParsedValue() as DerInteger;
                return integer == null
                    ? "Present, unable to parse"
                    : integer.PositiveValue.ToString();
            }
            catch (Exception)
            {
                return "Present, unable to parse";
            }
        }

        private void Finish(
            string finalResult,
            string finalRevocationStatus,
            string finalRevocationReason,
            string finalRevocationDate,
            StringBuilder checklist,
            StringBuilder details,
            string finalMessage)
        {
            Finish(
                finalResult,
                finalRevocationStatus,
                finalRevocationReason,
                finalRevocationDate,
                checklist,
                details,
                finalMessage,
                null,
                null,
                null,
                "-");
        }

        private void Finish(
            string finalResult,
            string finalRevocationStatus,
            string finalRevocationReason,
            string finalRevocationDate,
            StringBuilder checklist,
            StringBuilder details,
            string finalMessage,
            X509Certificate certificate,
            X509Crl crl,
            X509Certificate issuerCaCertificate,
            string signatureStatus)
        {
            Result = finalResult;
            RevocationStatus = finalRevocationStatus;
            RevocationReason = Safe(finalRevocationReason);
            RevocationDate = Safe(finalRevocationDate);
            ValidationChecklist = checklist.ToString().TrimEnd();
            Detail = BuildDetail(finalResult, finalMessage, details);
            CRLVerificationSummary =
                BuildSummary(
                    certificate,
                    crl,
                    issuerCaCertificate,
                    signatureStatus,
                    finalMessage);
            UpdatePresentation(
                certificate,
                crl,
                signatureStatus,
                ValidationChecklist);
        }

        private string BuildDetail(
            string finalResult,
            string finalMessage,
            StringBuilder details)
        {
            StringBuilder builder = new StringBuilder();
            builder.AppendLine("Standard X.509 CRL verification result: " + finalResult);
            builder.AppendLine(finalMessage);
            if (settings.ShowTechnicalDetails && details.Length > 0)
            {
                builder.AppendLine();
                builder.AppendLine(details.ToString().TrimEnd());
            }

            return builder.ToString().TrimEnd();
        }

        private string BuildSummary(
            X509Certificate certificate,
            X509Crl crl,
            X509Certificate issuerCaCertificate,
            string signatureStatus,
            string finalMessage)
        {
            StringBuilder builder = new StringBuilder();
            builder.AppendLine("Standard X.509 CRL Verification");
            builder.AppendLine("Result: " + Safe(Result));
            builder.AppendLine("Revocation Status: " + Safe(RevocationStatus));
            builder.AppendLine("Revocation Date: " + Safe(RevocationDate));
            builder.AppendLine("Revocation Reason: " + Safe(RevocationReason));
            builder.AppendLine("Message: " + Safe(finalMessage));

            if (certificate != null)
            {
                builder.AppendLine("Certificate Subject: " + Safe(certificate.SubjectDN == null ? "" : certificate.SubjectDN.ToString()));
                builder.AppendLine("Certificate Issuer: " + Safe(certificate.IssuerDN == null ? "" : certificate.IssuerDN.ToString()));
                builder.AppendLine("Certificate Serial: " + ToHexSerial(certificate.SerialNumber));
            }

            if (crl != null)
            {
                builder.AppendLine("CRL Issuer: " + Safe(crl.IssuerDN == null ? "" : crl.IssuerDN.ToString()));
                builder.AppendLine("This Update: " + crl.ThisUpdate.ToUniversalTime().ToString("u"));
                builder.AppendLine("Next Update: " + (crl.NextUpdate.HasValue ? crl.NextUpdate.Value.ToUniversalTime().ToString("u") : "Not Present"));
                builder.AppendLine("CRL Number: " + GetCrlNumber(crl));
                builder.AppendLine("Signature Algorithm: " + Safe(crl.SigAlgName));
            }

            if (issuerCaCertificate != null)
            {
                builder.AppendLine("Issuer CA Subject: " + Safe(issuerCaCertificate.SubjectDN == null ? "" : issuerCaCertificate.SubjectDN.ToString()));
            }

            builder.AppendLine("CRL Signature Status: " + Safe(signatureStatus));
            return builder.ToString().TrimEnd();
        }

        private void UpdatePresentation(
            X509Certificate certificate,
            X509Crl crl,
            string signatureStatus,
            string checklist)
        {
            presentation.UpdateStatus(
                Result,
                certificate == null ? "-" : ToHexSerial(certificate.SerialNumber),
                crl == null ? "-" : Safe(crl.IssuerDN == null ? "" : crl.IssuerDN.ToString()),
                crl == null ? "-" : crl.ThisUpdate.ToUniversalTime().ToString("u"),
                crl == null ? "-" : (crl.NextUpdate.HasValue ? crl.NextUpdate.Value.ToUniversalTime().ToString("u") : "Not Present"),
                crl == null ? "-" : GetCrlNumber(crl),
                crl == null ? "-" : Safe(crl.SigAlgName),
                signatureStatus,
                RevocationStatus,
                RevocationDate,
                RevocationReason,
                checklist);
        }

        private void UpdatePresentation(
            string certificateSerial,
            string crlIssuer,
            string thisUpdate,
            string nextUpdate,
            string crlNumber,
            string signatureAlgorithm,
            string signatureStatus,
            string checklist)
        {
            presentation.UpdateStatus(
                Result,
                certificateSerial,
                crlIssuer,
                thisUpdate,
                nextUpdate,
                crlNumber,
                signatureAlgorithm,
                signatureStatus,
                RevocationStatus,
                RevocationDate,
                RevocationReason,
                checklist);
        }

        private void ResetOutputs()
        {
            Result = "UNKNOWN";
            Detail = "";
            ValidationChecklist = "";
            CRLVerificationSummary = "";
            RevocationStatus = "UNKNOWN";
            RevocationReason = "";
            RevocationDate = "";
        }

        private string ToHexSerial(Org.BouncyCastle.Math.BigInteger serial)
        {
            if (serial == null)
            {
                return "-";
            }

            return serial.ToString(16).ToUpperInvariant();
        }

        private string Safe(string value)
        {
            return string.IsNullOrWhiteSpace(value) ? "-" : value.Trim();
        }

        private class CrlValidityResult
        {
            public bool Acceptable { get; set; }
            public string ChecklistLine { get; set; }
            public string DetailLine { get; set; }
        }

        private class CaCertificateValidationResult
        {
            public bool Acceptable { get; set; }
            public string ChecklistLine { get; set; }
            public string DetailLine { get; set; }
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
