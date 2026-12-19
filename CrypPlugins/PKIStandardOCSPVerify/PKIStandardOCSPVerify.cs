using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Ocsp;
using Org.BouncyCastle.X509;
using System;
using System.ComponentModel;
using System.Collections.Generic;
using System.Text;
using System.Windows.Controls;

namespace CrypTool.Plugins.PKIStandardOCSPVerify
{
    [PluginInfo(
        "PKI Standard OCSP Verify",
        "Verify a standard OCSP response for an X.509 certificate",
        "PKIStandardOCSPVerify/userdoc.xml",
        new[] { "CrypWin/images/default.png" })]
    [ComponentCategory(ComponentCategory.Protocols)]
    public class PKIStandardOCSPVerify : ICrypComponent
    {
        private const string OcspSigningOid = "1.3.6.1.5.5.7.3.9";

        private readonly PKIStandardOCSPVerifySettings settings =
            new PKIStandardOCSPVerifySettings();
        private readonly PKIStandardOCSPVerifyPresentation presentation =
            new PKIStandardOCSPVerifyPresentation();

        private string certificateDerBase64;
        private string issuerCaCertificateDerBase64;
        private string ocspResponseDerBase64;
        private string ocspRequestDerBase64;
        private string result;
        private string ocspStatus;
        private string signatureStatus;
        private string responder;
        private string thisUpdate;
        private string nextUpdate;
        private string revocationTime;
        private string revocationReason;
        private string validationChecklist;
        private string detail;
        private string ocspVerificationSummary;

        [PropertyInfo(Direction.InputData, "X.509 Certificate DER Base64", "Standard X.509 certificate encoded as DER Base64", true)]
        public string Certificate
        {
            get { return certificateDerBase64; }
            set { certificateDerBase64 = value; }
        }

        [PropertyInfo(Direction.InputData, "Issuer CA Certificate DER Base64", "Issuer CA certificate encoded as DER Base64", true)]
        public string IssuerCACertificate
        {
            get { return issuerCaCertificateDerBase64; }
            set { issuerCaCertificateDerBase64 = value; }
        }

        [PropertyInfo(Direction.InputData, "OCSP Response DER Base64", "Standard DER encoded OCSPResponse as Base64", true)]
        public string OCSPResponseDerBase64
        {
            get { return ocspResponseDerBase64; }
            set { ocspResponseDerBase64 = value; }
        }

        [PropertyInfo(Direction.InputData, "Original OCSP Request DER Base64", "Optional original OCSPRequest for request/response CertificateID matching", false)]
        public string OCSPRequestDerBase64
        {
            get { return ocspRequestDerBase64; }
            set { ocspRequestDerBase64 = value; }
        }

        [PropertyInfo(Direction.OutputData, "Result", "GOOD, REVOKED, UNKNOWN, or INVALID RESPONSE", false)]
        public string Result
        {
            get { return result; }
            private set
            {
                result = value;
                OnPropertyChanged("Result");
            }
        }

        [PropertyInfo(Direction.OutputData, "OCSP Status", "Trusted certificate status from the OCSP SingleResp after verification", false)]
        public string OCSPStatus
        {
            get { return ocspStatus; }
            private set
            {
                ocspStatus = value;
                OnPropertyChanged("OCSPStatus");
            }
        }

        [PropertyInfo(Direction.OutputData, "Signature Status", "PASS, FAIL, or NOT VERIFIED", false)]
        public string SignatureStatus
        {
            get { return signatureStatus; }
            private set
            {
                signatureStatus = value;
                OnPropertyChanged("SignatureStatus");
            }
        }

        [PropertyInfo(Direction.OutputData, "Responder", "OCSP responder identity", false)]
        public string Responder
        {
            get { return responder; }
            private set
            {
                responder = value;
                OnPropertyChanged("Responder");
            }
        }

        [PropertyInfo(Direction.OutputData, "This Update", "OCSP SingleResp thisUpdate", false)]
        public string ThisUpdate
        {
            get { return thisUpdate; }
            private set
            {
                thisUpdate = value;
                OnPropertyChanged("ThisUpdate");
            }
        }

        [PropertyInfo(Direction.OutputData, "Next Update", "OCSP SingleResp nextUpdate", false)]
        public string NextUpdate
        {
            get { return nextUpdate; }
            private set
            {
                nextUpdate = value;
                OnPropertyChanged("NextUpdate");
            }
        }

        [PropertyInfo(Direction.OutputData, "Revocation Time", "Revocation time if the OCSP response says REVOKED", false)]
        public string RevocationTime
        {
            get { return revocationTime; }
            private set
            {
                revocationTime = value;
                OnPropertyChanged("RevocationTime");
            }
        }

        [PropertyInfo(Direction.OutputData, "Revocation Reason", "Revocation reason if the OCSP response says REVOKED", false)]
        public string RevocationReason
        {
            get { return revocationReason; }
            private set
            {
                revocationReason = value;
                OnPropertyChanged("RevocationReason");
            }
        }

        [PropertyInfo(Direction.OutputData, "Validation Checklist", "Step-by-step OCSP response validation checklist", false)]
        public string ValidationChecklist
        {
            get { return validationChecklist; }
            private set
            {
                validationChecklist = value;
                OnPropertyChanged("ValidationChecklist");
            }
        }

        [PropertyInfo(Direction.OutputData, "Detail", "Detailed OCSP verification information", false)]
        public string Detail
        {
            get { return detail; }
            private set
            {
                detail = value;
                OnPropertyChanged("Detail");
            }
        }

        [PropertyInfo(Direction.OutputData, "OCSP Verification Summary", "Summary of OCSP response identity, signature, freshness, and certificate status", false)]
        public string OCSPVerificationSummary
        {
            get { return ocspVerificationSummary; }
            private set
            {
                ocspVerificationSummary = value;
                OnPropertyChanged("OCSPVerificationSummary");
            }
        }

        public void Execute()
        {
            ResetOutputs();
            UpdatePresentation("-", "-");

            StringBuilder checklist = new StringBuilder();
            StringBuilder details = new StringBuilder();
            checklist.AppendLine("STANDARD X.509 OCSP VERIFICATION");

            X509Certificate certificate;
            string certificateMessage;
            if (!TryParseCertificate(Certificate, out certificate, out certificateMessage))
            {
                checklist.AppendLine("[FAIL] Certificate format - " + certificateMessage);
                Finish("UNKNOWN", "UNKNOWN", "NOT VERIFIED", "-", "-", "-", "-", "-", checklist, details, "Certificate parsing failed.");
                return;
            }

            checklist.AppendLine("[OK] Certificate format");

            X509Certificate issuerCaCertificate;
            string issuerMessage;
            if (!TryParseCertificate(IssuerCACertificate, out issuerCaCertificate, out issuerMessage))
            {
                checklist.AppendLine("[FAIL] Issuer CA certificate - " + issuerMessage);
                Finish("UNKNOWN", "UNKNOWN", "NOT VERIFIED", "-", "-", "-", "-", "-", checklist, details, "Issuer CA certificate parsing failed.", certificate, null, null, null);
                return;
            }

            checklist.AppendLine("[OK] Issuer CA certificate");

            if (!IsIssuerMatch(certificate.IssuerDN, issuerCaCertificate.SubjectDN))
            {
                checklist.AppendLine("[FAIL] Issuer relationship - issuer CA subject does not match certificate issuer");
                details.AppendLine("Certificate Issuer: " + Safe(certificate.IssuerDN == null ? "" : certificate.IssuerDN.ToString()));
                details.AppendLine("Issuer CA Subject: " + Safe(issuerCaCertificate.SubjectDN == null ? "" : issuerCaCertificate.SubjectDN.ToString()));
                Finish("UNKNOWN", "UNKNOWN", "NOT VERIFIED", "-", "-", "-", "-", "-", checklist, details, "Issuer CA certificate does not match the leaf certificate issuer.", certificate, issuerCaCertificate, null, null);
                return;
            }

            checklist.AppendLine("[OK] Issuer relationship");

            OcspResp ocspResp;
            string responseMessage;
            if (!TryParseOcspResponse(OCSPResponseDerBase64, out ocspResp, out responseMessage))
            {
                checklist.AppendLine("[FAIL] OCSP response format - " + responseMessage);
                Finish("INVALID RESPONSE", "UNKNOWN", "NOT VERIFIED", "-", "-", "-", "-", "-", checklist, details, "OCSP response parsing failed.", certificate, issuerCaCertificate, null, null);
                return;
            }

            checklist.AppendLine("[OK] OCSP response format");

            int responseStatus = ocspResp.Status;
            string responseStatusText = GetOcspResponseStatusText(responseStatus);
            details.AppendLine("OCSP Response Status: " + responseStatusText);
            if (responseStatus != OcspRespStatus.Successful)
            {
                checklist.AppendLine("[UNKNOWN] OCSP response status - " + responseStatusText);
                Finish("UNKNOWN", "UNKNOWN", "NOT VERIFIED", "-", "-", "-", "-", "-", checklist, details, "OCSP responder did not return a successful BasicOCSPResponse.", certificate, issuerCaCertificate, null, null);
                return;
            }

            checklist.AppendLine("[OK] OCSP response status - successful");

            BasicOcspResp basicOcspResp = ocspResp.GetResponseObject() as BasicOcspResp;
            if (basicOcspResp == null)
            {
                checklist.AppendLine("[FAIL] BasicOCSPResponse - missing or unsupported response object");
                Finish("INVALID RESPONSE", "UNKNOWN", "NOT VERIFIED", "-", "-", "-", "-", "-", checklist, details, "OCSP response did not contain a BasicOCSPResponse.", certificate, issuerCaCertificate, null, null);
                return;
            }

            CertificateID expectedCertificateId = CreateCertificateId(issuerCaCertificate, certificate);
            SingleResp matchingResponse =
                FindMatchingSingleResponse(basicOcspResp.Responses, expectedCertificateId, issuerCaCertificate);
            if (matchingResponse == null)
            {
                checklist.AppendLine("[FAIL] Certificate ID - matching response not found");
                Finish("INVALID RESPONSE", "UNKNOWN", "NOT VERIFIED", "-", "-", "-", "-", "-", checklist, details, "No SingleResp matched the certificate being checked.", certificate, issuerCaCertificate, basicOcspResp, null);
                return;
            }

            checklist.AppendLine("[OK] Certificate ID - matched");

            string requestMatchMessage;
            if (!ValidateOptionalOriginalRequest(expectedCertificateId, matchingResponse.GetCertID(), out requestMatchMessage))
            {
                checklist.AppendLine("[FAIL] Original request match - " + requestMatchMessage);
                Finish("INVALID RESPONSE", "UNKNOWN", "NOT VERIFIED", "-", "-", "-", "-", "-", checklist, details, "Original request CertificateID does not match the response.", certificate, issuerCaCertificate, basicOcspResp, matchingResponse);
                return;
            }

            checklist.AppendLine(requestMatchMessage);

            FreshnessResult freshnessResult = CheckFreshness(matchingResponse);
            checklist.AppendLine(freshnessResult.ChecklistLine);
            details.AppendLine(freshnessResult.DetailLine);
            if (!freshnessResult.Acceptable)
            {
                Finish("UNKNOWN", "UNKNOWN", "NOT VERIFIED", "-", freshnessResult.ThisUpdateText, freshnessResult.NextUpdateText, "-", "-", checklist, details, "OCSP response freshness could not be accepted.", certificate, issuerCaCertificate, basicOcspResp, matchingResponse);
                return;
            }

            ResponderValidationResult responderResult =
                ValidateResponder(basicOcspResp, issuerCaCertificate);
            checklist.AppendLine(responderResult.IdentityChecklistLine);
            checklist.AppendLine(responderResult.AuthorizationChecklistLine);
            checklist.AppendLine(responderResult.SignatureChecklistLine);
            details.AppendLine(responderResult.DetailLine);
            if (!responderResult.Valid)
            {
                Finish("INVALID RESPONSE", "UNKNOWN", "FAIL", responderResult.ResponderText, freshnessResult.ThisUpdateText, freshnessResult.NextUpdateText, "-", "-", checklist, details, "OCSP response signature or responder authorization failed.", certificate, issuerCaCertificate, basicOcspResp, matchingResponse);
                return;
            }

            object status = matchingResponse.GetCertStatus();
            if (status == null)
            {
                checklist.AppendLine("[OK] Certificate status - GOOD");
                checklist.AppendLine("Result: GOOD");
                Finish("GOOD", "GOOD", "PASS", responderResult.ResponderText, freshnessResult.ThisUpdateText, freshnessResult.NextUpdateText, "-", "-", checklist, details, "OCSP responder reports GOOD for this certificate.", certificate, issuerCaCertificate, basicOcspResp, matchingResponse, responderResult.ResponderType);
                return;
            }

            RevokedStatus revokedStatus = status as RevokedStatus;
            if (revokedStatus != null)
            {
                string revokedTime = revokedStatus.RevocationTime.ToUniversalTime().ToString("u");
                string reason = revokedStatus.HasRevocationReason
                    ? GetReasonCodeText(revokedStatus.RevocationReason)
                    : "Not Provided";
                checklist.AppendLine("[FAIL] Certificate status - REVOKED");
                checklist.AppendLine("Revocation Time: " + revokedTime);
                checklist.AppendLine("Revocation Reason: " + reason);
                checklist.AppendLine("Result: REVOKED");
                Finish("REVOKED", "REVOKED", "PASS", responderResult.ResponderText, freshnessResult.ThisUpdateText, freshnessResult.NextUpdateText, revokedTime, reason, checklist, details, "OCSP responder reports REVOKED for this certificate.", certificate, issuerCaCertificate, basicOcspResp, matchingResponse, responderResult.ResponderType);
                return;
            }

            UnknownStatus unknownStatus = status as UnknownStatus;
            if (unknownStatus != null)
            {
                checklist.AppendLine("[UNKNOWN] Certificate status - responder returned UNKNOWN");
                checklist.AppendLine("Result: UNKNOWN");
                Finish("UNKNOWN", "UNKNOWN", "PASS", responderResult.ResponderText, freshnessResult.ThisUpdateText, freshnessResult.NextUpdateText, "-", "-", checklist, details, "OCSP responder returned UNKNOWN for this certificate.", certificate, issuerCaCertificate, basicOcspResp, matchingResponse, responderResult.ResponderType);
                return;
            }

            checklist.AppendLine("[UNKNOWN] Certificate status - unsupported status object");
            checklist.AppendLine("Result: UNKNOWN");
            Finish("UNKNOWN", "UNKNOWN", "PASS", responderResult.ResponderText, freshnessResult.ThisUpdateText, freshnessResult.NextUpdateText, "-", "-", checklist, details, "OCSP response contained an unsupported certificate status object.", certificate, issuerCaCertificate, basicOcspResp, matchingResponse, responderResult.ResponderType);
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
            string representation;
            if (!TryExtractCertificateDerBytes(base64, out derBytes, out representation, out message))
            {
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

                message = "certificate parsed from " + representation + ".";
                return true;
            }
            catch (Exception ex)
            {
                message = "decoded bytes are not a valid X.509 certificate: " + ex.Message;
                return false;
            }
        }

        private bool TryExtractCertificateDerBytes(
            string certificateText,
            out byte[] derBytes,
            out string representation,
            out string message)
        {
            derBytes = new byte[0];
            representation = "unknown input";
            message = "";

            string trimmed = certificateText.Trim();
            string pemBody;
            if (TryExtractPemCertificateBody(trimmed, out pemBody))
            {
                if (TryDecodeBase64(pemBody, out derBytes, out message))
                {
                    representation = "PEM certificate";
                    return true;
                }

                message = "PEM certificate body is not valid Base64: " + message;
                return false;
            }

            if (TryDecodeBase64(trimmed, out derBytes, out message))
            {
                representation = "DER Base64";
                return true;
            }

            byte[] candidateBytes;
            string candidateMessage;
            if (TryFindEmbeddedCertificateBase64(
                    trimmed,
                    out candidateBytes,
                    out candidateMessage))
            {
                derBytes = candidateBytes;
                representation = "embedded DER Base64 block";
                message = candidateMessage;
                return true;
            }

            message = "certificate input is not valid DER Base64, PEM certificate, or an embedded X.509 certificate Base64 block: " + message;
            return false;
        }

        private bool TryExtractPemCertificateBody(
            string text,
            out string pemBody)
        {
            pemBody = "";
            const string beginMarker = "-----BEGIN CERTIFICATE-----";
            const string endMarker = "-----END CERTIFICATE-----";

            int begin = text.IndexOf(beginMarker, StringComparison.Ordinal);
            if (begin < 0)
            {
                return false;
            }

            int contentStart = begin + beginMarker.Length;
            int end = text.IndexOf(endMarker, contentStart, StringComparison.Ordinal);
            if (end < 0)
            {
                return false;
            }

            pemBody = text.Substring(contentStart, end - contentStart);
            return true;
        }

        private bool TryFindEmbeddedCertificateBase64(
            string text,
            out byte[] derBytes,
            out string message)
        {
            derBytes = new byte[0];
            message = "";

            string[] lines = text.Split(new[] { "\r\n", "\n", "\r" }, StringSplitOptions.None);
            StringBuilder candidate = new StringBuilder();
            for (int i = 0; i < lines.Length; i++)
            {
                string line = lines[i].Trim();
                if (LooksLikeBase64Line(line))
                {
                    candidate.Append(line);
                    continue;
                }

                if (candidate.Length > 0)
                {
                    if (TryDecodeCandidateCertificate(candidate.ToString(), out derBytes))
                    {
                        message = "embedded certificate Base64 block parsed.";
                        return true;
                    }

                    candidate.Length = 0;
                }
            }

            if (candidate.Length > 0 &&
                TryDecodeCandidateCertificate(candidate.ToString(), out derBytes))
            {
                message = "embedded certificate Base64 block parsed.";
                return true;
            }

            message = "no embedded X.509 certificate Base64 block could be parsed.";
            return false;
        }

        private bool TryDecodeCandidateCertificate(
            string candidate,
            out byte[] derBytes)
        {
            derBytes = new byte[0];
            if (candidate.Length < 64)
            {
                return false;
            }

            string message;
            if (!TryDecodeBase64(candidate, out derBytes, out message))
            {
                return false;
            }

            try
            {
                X509Certificate parsed =
                    new X509CertificateParser().ReadCertificate(derBytes);
                return parsed != null;
            }
            catch (Exception)
            {
                return false;
            }
        }

        private bool LooksLikeBase64Line(string line)
        {
            if (string.IsNullOrWhiteSpace(line))
            {
                return false;
            }

            for (int i = 0; i < line.Length; i++)
            {
                char ch = line[i];
                bool valid =
                    (ch >= 'A' && ch <= 'Z') ||
                    (ch >= 'a' && ch <= 'z') ||
                    (ch >= '0' && ch <= '9') ||
                    ch == '+' ||
                    ch == '/' ||
                    ch == '=';
                if (!valid)
                {
                    return false;
                }
            }

            return true;
        }

        private bool TryDecodeBase64(
            string text,
            out byte[] bytes,
            out string message)
        {
            bytes = new byte[0];
            message = "";

            try
            {
                bytes = Convert.FromBase64String(text);
                return true;
            }
            catch (FormatException ex)
            {
                message = ex.Message;
                return false;
            }
        }

        private bool TryParseOcspResponse(
            string base64,
            out OcspResp response,
            out string message)
        {
            response = null;
            message = "";

            if (string.IsNullOrWhiteSpace(base64))
            {
                message = "no OCSPResponse DER Base64 input";
                return false;
            }

            int maximumBytes = ClampMaximumResponseBytes();
            int maximumBase64Length = ((maximumBytes + 2) / 3) * 4 + 16;
            string trimmed = base64.Trim();
            if (trimmed.Length > maximumBase64Length)
            {
                message = "OCSPResponse input exceeds configured maximum size.";
                return false;
            }

            byte[] responseBytes;
            try
            {
                responseBytes = Convert.FromBase64String(trimmed);
            }
            catch (FormatException ex)
            {
                message = "OCSP response input is not valid Base64: " + ex.Message;
                return false;
            }

            if (responseBytes.Length > maximumBytes)
            {
                message = "OCSPResponse DER size exceeds configured maximum size.";
                return false;
            }

            try
            {
                response = new OcspResp(responseBytes);
                message = "OCSPResponse parsed.";
                return true;
            }
            catch (Exception ex)
            {
                message = "decoded bytes are not a valid OCSPResponse structure: " + ex.Message;
                return false;
            }
        }

        private CertificateID CreateCertificateId(
            X509Certificate issuerCaCertificate,
            X509Certificate certificate)
        {
#pragma warning disable 0618
            return new CertificateID(
                CertificateID.HashSha1,
                issuerCaCertificate,
                certificate.SerialNumber);
#pragma warning restore 0618
        }

        private SingleResp FindMatchingSingleResponse(
            SingleResp[] responses,
            CertificateID expectedCertificateId,
            X509Certificate issuerCaCertificate)
        {
            if (responses == null)
            {
                return null;
            }

            for (int i = 0; i < responses.Length; i++)
            {
                if (responses[i] == null)
                {
                    continue;
                }

                CertificateID responseCertificateId = responses[i].GetCertID();
                if (CertificateIdsMatch(responseCertificateId, expectedCertificateId, issuerCaCertificate))
                {
                    return responses[i];
                }
            }

            return null;
        }

        private bool ValidateOptionalOriginalRequest(
            CertificateID expectedCertificateId,
            CertificateID responseCertificateId,
            out string checklistLine)
        {
            checklistLine = "";

            if (string.IsNullOrWhiteSpace(OCSPRequestDerBase64))
            {
                checklistLine = "[SKIPPED] Original request match - request not provided";
                return true;
            }

            byte[] requestBytes;
            try
            {
                requestBytes = Convert.FromBase64String(OCSPRequestDerBase64.Trim());
            }
            catch (FormatException ex)
            {
                checklistLine = "original request is not valid Base64: " + ex.Message;
                return false;
            }

            try
            {
                OcspReq request = new OcspReq(requestBytes);
                Req[] requests = request.GetRequestList();
                if (requests == null || requests.Length == 0)
                {
                    checklistLine = "original request contains no certificate requests";
                    return false;
                }

                for (int i = 0; i < requests.Length; i++)
                {
                    CertificateID requestCertificateId = requests[i].GetCertID();
                    if (requestCertificateId != null &&
                        requestCertificateId.Equals(expectedCertificateId) &&
                        responseCertificateId != null &&
                        responseCertificateId.Equals(requestCertificateId))
                    {
                        checklistLine = "[OK] Original request match";
                        return true;
                    }
                }

                checklistLine = "original request CertificateID does not match this response";
                return false;
            }
            catch (Exception ex)
            {
                checklistLine = "original request is not a valid OCSPRequest: " + ex.Message;
                return false;
            }
        }

        private FreshnessResult CheckFreshness(SingleResp singleResp)
        {
            FreshnessResult result = new FreshnessResult();
            DateTime now = DateTime.UtcNow;
            TimeSpan skew = TimeSpan.FromMinutes(ClampAllowedClockSkewMinutes());
            DateTime thisUpdateUtc = singleResp.ThisUpdate.ToUniversalTime();
            DateTime? nextUpdateUtc = singleResp.NextUpdate.HasValue
                ? (DateTime?)singleResp.NextUpdate.Value.ToUniversalTime()
                : null;

            result.ThisUpdateText = thisUpdateUtc.ToString("u");
            result.NextUpdateText = nextUpdateUtc.HasValue
                ? nextUpdateUtc.Value.ToString("u")
                : "Not Present";

            if (thisUpdateUtc > now.Add(skew))
            {
                result.Acceptable = false;
                result.ChecklistLine = "[UNKNOWN] Response freshness - thisUpdate is in the future";
                result.DetailLine = "OCSP thisUpdate is later than current time plus allowed clock skew.";
                return result;
            }

            if (nextUpdateUtc.HasValue && now.Subtract(skew) > nextUpdateUtc.Value)
            {
                result.Acceptable = false;
                result.ChecklistLine = "[UNKNOWN] Response freshness - response is stale";
                result.DetailLine = "OCSP nextUpdate is earlier than current time minus allowed clock skew.";
                return result;
            }

            result.Acceptable = true;
            result.ChecklistLine = nextUpdateUtc.HasValue
                ? "[OK] Response freshness"
                : "[OK] Response freshness - nextUpdate not provided";
            result.DetailLine = nextUpdateUtc.HasValue
                ? "OCSP response time values are acceptable."
                : "OCSP response has no nextUpdate. This is allowed, but the verifier cannot know the responder's intended expiry time.";
            return result;
        }

        private ResponderValidationResult ValidateResponder(
            BasicOcspResp basicOcspResp,
            X509Certificate issuerCaCertificate)
        {
            ResponderValidationResult result = new ResponderValidationResult();
            result.ResponderText = Safe(basicOcspResp.ResponderId == null ? "" : basicOcspResp.ResponderId.ToString());
            result.ResponderType = "Unknown";
            result.SignatureStatus = "FAIL";

            try
            {
                if (basicOcspResp.Verify(issuerCaCertificate.GetPublicKey()))
                {
                    result.Valid = true;
                    result.ResponderType = "Issuer CA";
                    result.ResponderText = Safe(issuerCaCertificate.SubjectDN == null ? "" : issuerCaCertificate.SubjectDN.ToString());
                    result.SignatureStatus = "PASS";
                    result.IdentityChecklistLine = "[OK] Responder identity - issuer CA";
                    result.AuthorizationChecklistLine = "[OK] Responder authorization - issuer CA directly signed the response";
                    result.SignatureChecklistLine = "[OK] OCSP response signature";
                    result.DetailLine = "BasicOCSPResponse signature verified with the issuer CA public key.";
                    return result;
                }
            }
            catch (Exception ex)
            {
                result.DetailLine = "Issuer CA direct signature verification failed: " + ex.Message;
            }

            X509Certificate[] responderCertificates;
            try
            {
                responderCertificates = basicOcspResp.GetCerts();
            }
            catch (Exception ex)
            {
                result.Valid = false;
                result.IdentityChecklistLine = "[FAIL] Responder identity - unable to read embedded responder certificates";
                result.AuthorizationChecklistLine = "[FAIL] Responder authorization";
                result.SignatureChecklistLine = "[FAIL] OCSP response signature";
                result.DetailLine = "Could not read responder certificates from BasicOCSPResponse: " + ex.Message;
                return result;
            }

            if (responderCertificates == null || responderCertificates.Length == 0)
            {
                result.Valid = false;
                result.IdentityChecklistLine = "[FAIL] Responder identity - no delegated responder certificate";
                result.AuthorizationChecklistLine = "[FAIL] Responder authorization";
                result.SignatureChecklistLine = "[FAIL] OCSP response signature";
                result.DetailLine = AppendLine(result.DetailLine, "Issuer CA did not verify the response signature, and the response contains no delegated responder certificate.");
                return result;
            }

            StringBuilder delegatedDetails = new StringBuilder();
            for (int i = 0; i < responderCertificates.Length; i++)
            {
                X509Certificate responderCertificate = responderCertificates[i];
                string responderSubject = Safe(responderCertificate.SubjectDN == null ? "" : responderCertificate.SubjectDN.ToString());

                if (!CanVerifyBasicOcspSignature(basicOcspResp, responderCertificate))
                {
                    delegatedDetails.AppendLine("Responder candidate " + responderSubject + ": response signature does not verify with this certificate.");
                    continue;
                }

                if (!IsIssuerMatch(responderCertificate.IssuerDN, issuerCaCertificate.SubjectDN))
                {
                    delegatedDetails.AppendLine("Responder candidate " + responderSubject + ": issuer does not match issuer CA subject.");
                    continue;
                }

                try
                {
                    responderCertificate.Verify(issuerCaCertificate.GetPublicKey());
                }
                catch (Exception ex)
                {
                    delegatedDetails.AppendLine("Responder candidate " + responderSubject + ": certificate signature is not verified by issuer CA: " + ex.Message);
                    continue;
                }

                try
                {
                    responderCertificate.CheckValidity(DateTime.UtcNow);
                }
                catch (Exception ex)
                {
                    delegatedDetails.AppendLine("Responder candidate " + responderSubject + ": certificate is not currently valid: " + ex.Message);
                    continue;
                }

                if (!HasOcspSigningExtendedKeyUsage(responderCertificate))
                {
                    delegatedDetails.AppendLine("Responder candidate " + responderSubject + ": missing OCSPSigning EKU.");
                    continue;
                }

                result.Valid = true;
                result.ResponderType = "Delegated OCSP Responder";
                result.ResponderText = responderSubject;
                result.SignatureStatus = "PASS";
                result.IdentityChecklistLine = "[OK] Responder identity - delegated responder";
                result.AuthorizationChecklistLine = "[OK] Responder authorization - OCSPSigning EKU and issuer signature verified";
                result.SignatureChecklistLine = "[OK] OCSP response signature";
                result.DetailLine = AppendLine(result.DetailLine, "Delegated responder certificate verified: " + responderSubject);
                return result;
            }

            result.Valid = false;
            result.IdentityChecklistLine = "[FAIL] Responder identity - no trusted responder certificate";
            result.AuthorizationChecklistLine = "[FAIL] Responder authorization";
            result.SignatureChecklistLine = "[FAIL] OCSP response signature";
            result.DetailLine = AppendLine(result.DetailLine, delegatedDetails.ToString().TrimEnd());
            return result;
        }

        private bool CanVerifyBasicOcspSignature(
            BasicOcspResp basicOcspResp,
            X509Certificate responderCertificate)
        {
            try
            {
                return basicOcspResp.Verify(responderCertificate.GetPublicKey());
            }
            catch (Exception)
            {
                return false;
            }
        }

        private bool HasOcspSigningExtendedKeyUsage(X509Certificate certificate)
        {
            IList<DerObjectIdentifier> usages;
            try
            {
                usages = certificate.GetExtendedKeyUsage();
            }
            catch (Exception)
            {
                return false;
            }

            if (usages == null)
            {
                return false;
            }

            foreach (object usage in usages)
            {
                DerObjectIdentifier oid = usage as DerObjectIdentifier;
                if (oid != null &&
                    string.Equals(oid.Id, OcspSigningOid, StringComparison.Ordinal))
                {
                    return true;
                }

                KeyPurposeID keyPurpose = usage as KeyPurposeID;
                if (keyPurpose != null &&
                    string.Equals(keyPurpose.Id, OcspSigningOid, StringComparison.Ordinal))
                {
                    return true;
                }

                if (usage != null &&
                    string.Equals(usage.ToString(), OcspSigningOid, StringComparison.Ordinal))
                {
                    return true;
                }
            }

            return false;
        }

        private bool CertificateIdsMatch(
            CertificateID candidate,
            CertificateID expected,
            X509Certificate issuerCaCertificate)
        {
            if (candidate == null || expected == null)
            {
                return false;
            }

            if (candidate.Equals(expected))
            {
                return true;
            }

            try
            {
                return candidate.SerialNumber.Equals(expected.SerialNumber) &&
                       candidate.MatchesIssuer(issuerCaCertificate);
            }
            catch (Exception)
            {
                return false;
            }
        }

        private bool IsIssuerMatch(
            X509Name left,
            X509Name right)
        {
            if (left == null || right == null)
            {
                return false;
            }

            return left.Equivalent(right);
        }

        private string GetOcspResponseStatusText(int status)
        {
            if (status == OcspRespStatus.Successful)
            {
                return "successful";
            }

            if (status == OcspRespStatus.MalformedRequest)
            {
                return "malformedRequest";
            }

            if (status == OcspRespStatus.InternalError)
            {
                return "internalError";
            }

            if (status == OcspRespStatus.TryLater)
            {
                return "tryLater";
            }

            if (status == OcspRespStatus.SigRequired)
            {
                return "sigRequired";
            }

            if (status == OcspRespStatus.Unauthorized)
            {
                return "unauthorized";
            }

            return "unknown status (" + status + ")";
        }

        private string GetReasonCodeText(int reason)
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

        private void Finish(
            string finalResult,
            string finalOcspStatus,
            string finalSignatureStatus,
            string finalResponder,
            string finalThisUpdate,
            string finalNextUpdate,
            string finalRevocationTime,
            string finalRevocationReason,
            StringBuilder checklist,
            StringBuilder details,
            string finalMessage)
        {
            Finish(
                finalResult,
                finalOcspStatus,
                finalSignatureStatus,
                finalResponder,
                finalThisUpdate,
                finalNextUpdate,
                finalRevocationTime,
                finalRevocationReason,
                checklist,
                details,
                finalMessage,
                null,
                null,
                null,
                null,
                "-");
        }

        private void Finish(
            string finalResult,
            string finalOcspStatus,
            string finalSignatureStatus,
            string finalResponder,
            string finalThisUpdate,
            string finalNextUpdate,
            string finalRevocationTime,
            string finalRevocationReason,
            StringBuilder checklist,
            StringBuilder details,
            string finalMessage,
            X509Certificate certificate,
            X509Certificate issuerCaCertificate,
            BasicOcspResp basicOcspResp,
            SingleResp singleResp)
        {
            Finish(
                finalResult,
                finalOcspStatus,
                finalSignatureStatus,
                finalResponder,
                finalThisUpdate,
                finalNextUpdate,
                finalRevocationTime,
                finalRevocationReason,
                checklist,
                details,
                finalMessage,
                certificate,
                issuerCaCertificate,
                basicOcspResp,
                singleResp,
                "-");
        }

        private void Finish(
            string finalResult,
            string finalOcspStatus,
            string finalSignatureStatus,
            string finalResponder,
            string finalThisUpdate,
            string finalNextUpdate,
            string finalRevocationTime,
            string finalRevocationReason,
            StringBuilder checklist,
            StringBuilder details,
            string finalMessage,
            X509Certificate certificate,
            X509Certificate issuerCaCertificate,
            BasicOcspResp basicOcspResp,
            SingleResp singleResp,
            string responderType)
        {
            Result = finalResult;
            OCSPStatus = finalOcspStatus;
            SignatureStatus = finalSignatureStatus;
            Responder = finalResponder;
            ThisUpdate = finalThisUpdate;
            NextUpdate = finalNextUpdate;
            RevocationTime = finalRevocationTime;
            RevocationReason = finalRevocationReason;
            ValidationChecklist = checklist.ToString().TrimEnd();
            Detail = BuildDetail(
                finalResult,
                finalMessage,
                details,
                certificate,
                issuerCaCertificate,
                basicOcspResp,
                singleResp,
                responderType);
            OCSPVerificationSummary = BuildSummary(
                finalMessage,
                certificate,
                issuerCaCertificate,
                basicOcspResp,
                singleResp,
                responderType);
            UpdatePresentation(
                certificate == null ? "-" : ToHexSerial(certificate.SerialNumber),
                responderType);
        }

        private string BuildDetail(
            string finalResult,
            string finalMessage,
            StringBuilder details,
            X509Certificate certificate,
            X509Certificate issuerCaCertificate,
            BasicOcspResp basicOcspResp,
            SingleResp singleResp,
            string responderType)
        {
            StringBuilder builder = new StringBuilder();
            builder.AppendLine("Standard X.509 OCSP verification result: " + finalResult);
            builder.AppendLine(finalMessage);
            builder.AppendLine();
            builder.AppendLine("Certificate Subject: " + (certificate == null ? "-" : Safe(certificate.SubjectDN == null ? "" : certificate.SubjectDN.ToString())));
            builder.AppendLine("Certificate Serial: " + (certificate == null ? "-" : ToHexSerial(certificate.SerialNumber)));
            builder.AppendLine("Issuer CA: " + (issuerCaCertificate == null ? "-" : Safe(issuerCaCertificate.SubjectDN == null ? "" : issuerCaCertificate.SubjectDN.ToString())));
            builder.AppendLine("Trusted Certificate Status: " + Safe(OCSPStatus));
            builder.AppendLine("Responder Type: " + Safe(responderType));
            builder.AppendLine("Responder Subject: " + Safe(Responder));
            builder.AppendLine("Signature Status: " + Safe(SignatureStatus));
            builder.AppendLine("Certificate ID Match: " + (singleResp == null ? "-" : "Matched"));
            builder.AppendLine("This Update: " + Safe(ThisUpdate));
            builder.AppendLine("Next Update: " + Safe(NextUpdate));
            builder.AppendLine("Certificate Status: " + Safe(OCSPStatus));
            builder.AppendLine("Revocation Time: " + Safe(RevocationTime));
            builder.AppendLine("Revocation Reason: " + Safe(RevocationReason));
            builder.AppendLine("Final Result: " + Safe(finalResult));
            if (basicOcspResp != null)
            {
                builder.AppendLine("Response Signature Algorithm: " + Safe(basicOcspResp.SignatureAlgName));
                builder.AppendLine("Produced At: " + basicOcspResp.ProducedAt.ToUniversalTime().ToString("u"));
            }

            if (details.Length > 0)
            {
                builder.AppendLine();
                builder.AppendLine(details.ToString().TrimEnd());
            }

            return builder.ToString().TrimEnd();
        }

        private string BuildSummary(
            string finalMessage,
            X509Certificate certificate,
            X509Certificate issuerCaCertificate,
            BasicOcspResp basicOcspResp,
            SingleResp singleResp,
            string responderType)
        {
            StringBuilder builder = new StringBuilder();
            builder.AppendLine("Standard X.509 OCSP Verification");
            builder.AppendLine("Result: " + Safe(Result));
            builder.AppendLine("OCSP Status: " + Safe(OCSPStatus));
            builder.AppendLine("Signature Status: " + Safe(SignatureStatus));
            builder.AppendLine("Responder Type: " + Safe(responderType));
            builder.AppendLine("Responder: " + Safe(Responder));
            builder.AppendLine("This Update: " + Safe(ThisUpdate));
            builder.AppendLine("Next Update: " + Safe(NextUpdate));
            builder.AppendLine("Revocation Time: " + Safe(RevocationTime));
            builder.AppendLine("Revocation Reason: " + Safe(RevocationReason));
            builder.AppendLine("Message: " + Safe(finalMessage));

            if (certificate != null)
            {
                builder.AppendLine("Certificate Subject: " + Safe(certificate.SubjectDN == null ? "" : certificate.SubjectDN.ToString()));
                builder.AppendLine("Certificate Issuer: " + Safe(certificate.IssuerDN == null ? "" : certificate.IssuerDN.ToString()));
                builder.AppendLine("Certificate Serial: " + ToHexSerial(certificate.SerialNumber));
            }

            if (issuerCaCertificate != null)
            {
                builder.AppendLine("Issuer CA Subject: " + Safe(issuerCaCertificate.SubjectDN == null ? "" : issuerCaCertificate.SubjectDN.ToString()));
            }

            if (basicOcspResp != null)
            {
                builder.AppendLine("Response Signature Algorithm: " + Safe(basicOcspResp.SignatureAlgName));
                builder.AppendLine("Produced At: " + basicOcspResp.ProducedAt.ToUniversalTime().ToString("u"));
            }

            if (singleResp != null)
            {
                builder.AppendLine("SingleResp This Update: " + singleResp.ThisUpdate.ToUniversalTime().ToString("u"));
                builder.AppendLine("SingleResp Next Update: " + (singleResp.NextUpdate.HasValue ? singleResp.NextUpdate.Value.ToUniversalTime().ToString("u") : "Not Present"));
            }

            return builder.ToString().TrimEnd();
        }

        private void UpdatePresentation(
            string certificateSerial,
            string responderType)
        {
            presentation.UpdateStatus(
                Result,
                certificateSerial,
                Responder,
                responderType,
                SignatureStatus,
                ThisUpdate,
                NextUpdate,
                OCSPStatus,
                RevocationTime,
                RevocationReason,
                ValidationChecklist);
        }

        private void ResetOutputs()
        {
            Result = "UNKNOWN";
            OCSPStatus = "UNKNOWN";
            SignatureStatus = "NOT VERIFIED";
            Responder = "";
            ThisUpdate = "";
            NextUpdate = "";
            RevocationTime = "";
            RevocationReason = "";
            ValidationChecklist = "";
            Detail = "";
            OCSPVerificationSummary = "";
        }

        private int ClampAllowedClockSkewMinutes()
        {
            if (settings.AllowedClockSkewMinutes < 0)
            {
                return 0;
            }

            if (settings.AllowedClockSkewMinutes > 30)
            {
                return 30;
            }

            return settings.AllowedClockSkewMinutes;
        }

        private int ClampMaximumResponseBytes()
        {
            int megabytes = settings.MaximumResponseSizeMegabytes;
            if (megabytes < 1)
            {
                megabytes = 1;
            }

            if (megabytes > 10)
            {
                megabytes = 10;
            }

            return megabytes * 1024 * 1024;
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

        private string AppendLine(string current, string line)
        {
            if (string.IsNullOrWhiteSpace(line))
            {
                return current;
            }

            if (string.IsNullOrWhiteSpace(current))
            {
                return line;
            }

            return current + Environment.NewLine + line;
        }

        private class FreshnessResult
        {
            public bool Acceptable { get; set; }
            public string ChecklistLine { get; set; }
            public string DetailLine { get; set; }
            public string ThisUpdateText { get; set; }
            public string NextUpdateText { get; set; }
        }

        private class ResponderValidationResult
        {
            public bool Valid { get; set; }
            public string ResponderText { get; set; }
            public string ResponderType { get; set; }
            public string SignatureStatus { get; set; }
            public string IdentityChecklistLine { get; set; }
            public string AuthorizationChecklistLine { get; set; }
            public string SignatureChecklistLine { get; set; }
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
