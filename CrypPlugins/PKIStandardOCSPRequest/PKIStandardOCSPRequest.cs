using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Ocsp;
using Org.BouncyCastle.X509;
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Text;
using System.Windows.Controls;

namespace CrypTool.Plugins.PKIStandardOCSPRequest
{
    [PluginInfo(
        "PKI Standard OCSP Request",
        "Create a standard OCSP request for an X.509 certificate",
        "PKIStandardOCSPRequest/userdoc.xml",
        new[] { "CrypWin/images/default.png" })]
    [ComponentCategory(ComponentCategory.Protocols)]
    public class PKIStandardOCSPRequest : ICrypComponent
    {
        private const string AuthorityInformationAccessOid = "1.3.6.1.5.5.7.1.1";
        private const string OcspAccessMethodOid = "1.3.6.1.5.5.7.48.1";

        private readonly PKIStandardOCSPRequestSettings settings =
            new PKIStandardOCSPRequestSettings();
        private readonly PKIStandardOCSPRequestPresentation presentation =
            new PKIStandardOCSPRequestPresentation();

        private string certificateDerBase64;
        private string issuerCaCertificateDerBase64;
        private string ocspResponderUrl;
        private string ocspRequestDerBase64;
        private string responderUrl;
        private string certificateIdSummary;
        private string requestSummary;
        private string status;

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

        [PropertyInfo(Direction.InputData, "OCSP Responder URL", "Optional OCSP responder URL. If empty, the certificate AIA extension is used.", false)]
        public string OCSPResponderUrl
        {
            get { return ocspResponderUrl; }
            set { ocspResponderUrl = value; }
        }

        [PropertyInfo(Direction.OutputData, "OCSP Request DER Base64", "Standard DER encoded OCSPRequest as Base64", false)]
        public string OCSPRequestDerBase64
        {
            get { return ocspRequestDerBase64; }
            private set
            {
                ocspRequestDerBase64 = value;
                OnPropertyChanged("OCSPRequestDerBase64");
            }
        }

        [PropertyInfo(Direction.OutputData, "Responder URL", "OCSP responder URL from input or certificate AIA extension", false)]
        public string ResponderUrl
        {
            get { return responderUrl; }
            private set
            {
                responderUrl = value;
                OnPropertyChanged("ResponderUrl");
            }
        }

        [PropertyInfo(Direction.OutputData, "Certificate ID Summary", "Educational summary of the OCSP CertificateID", false)]
        public string CertificateIDSummary
        {
            get { return certificateIdSummary; }
            private set
            {
                certificateIdSummary = value;
                OnPropertyChanged("CertificateIDSummary");
            }
        }

        [PropertyInfo(Direction.OutputData, "Request Summary", "Summary of the generated standard OCSP request", false)]
        public string RequestSummary
        {
            get { return requestSummary; }
            private set
            {
                requestSummary = value;
                OnPropertyChanged("RequestSummary");
            }
        }

        [PropertyInfo(Direction.OutputData, "Status", "SUCCESS, OCSP URL NOT FOUND, INVALID CERTIFICATE, INVALID ISSUER CERTIFICATE, ISSUER MISMATCH, or REQUEST ERROR", false)]
        public string Status
        {
            get { return status; }
            private set
            {
                status = value;
                OnPropertyChanged("Status");
            }
        }

        public void Execute()
        {
            ResetOutputs();
            UpdatePresentation("-", "-", "-", "-", "-", "-", "-", "-", "-");

            X509Certificate leafCertificate;
            string certificateMessage;
            if (!TryParseCertificate(Certificate, out leafCertificate, out certificateMessage))
            {
                FinishError("INVALID CERTIFICATE", certificateMessage);
                return;
            }

            X509Certificate issuerCertificate;
            string issuerMessage;
            if (!TryParseCertificate(IssuerCACertificate, out issuerCertificate, out issuerMessage))
            {
                FinishError("INVALID ISSUER CERTIFICATE", issuerMessage, leafCertificate, null, "-", null, 0);
                return;
            }

            if (!IsIssuerMatch(leafCertificate, issuerCertificate))
            {
                FinishError(
                    "ISSUER MISMATCH",
                    "Leaf certificate issuer does not match issuer CA certificate subject.",
                    leafCertificate,
                    issuerCertificate,
                    "-",
                    null,
                    0);
                return;
            }

            string resolvedResponderUrl = ResolveResponderUrl(leafCertificate);
            string finalStatus = string.IsNullOrWhiteSpace(resolvedResponderUrl)
                ? "OCSP URL NOT FOUND"
                : "SUCCESS";

            try
            {
#pragma warning disable 0618
                CertificateID certificateId =
                    new CertificateID(
                        CertificateID.HashSha1,
                        issuerCertificate,
                        leafCertificate.SerialNumber);
#pragma warning restore 0618

                OcspReqGenerator generator = new OcspReqGenerator();
                generator.AddRequest(certificateId);
                OcspReq request = generator.Generate();
                byte[] requestBytes = request.GetEncoded();

                OCSPRequestDerBase64 = Convert.ToBase64String(requestBytes);
                ResponderUrl = resolvedResponderUrl;
                CertificateIDSummary = BuildCertificateIdSummary(certificateId);
                RequestSummary = BuildRequestSummary(
                    leafCertificate,
                    issuerCertificate,
                    resolvedResponderUrl,
                    certificateId,
                    requestBytes.Length,
                    finalStatus);
                Status = finalStatus;

                UpdatePresentation(
                    Status,
                    leafCertificate.SubjectDN == null ? "-" : leafCertificate.SubjectDN.ToString(),
                    issuerCertificate.SubjectDN == null ? "-" : issuerCertificate.SubjectDN.ToString(),
                    ResponderUrl,
                    ToHexSerial(leafCertificate.SerialNumber),
                    "SHA-1",
                    ToColonHex(certificateId.GetIssuerNameHash()),
                    ToColonHex(certificateId.GetIssuerKeyHash()),
                    requestBytes.Length + " bytes");
            }
            catch (Exception ex)
            {
                FinishError(
                    "REQUEST ERROR",
                    "OCSP request creation failed: " + ex.Message,
                    leafCertificate,
                    issuerCertificate,
                    resolvedResponderUrl,
                    null,
                    0);
            }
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
                message = "No certificate DER Base64 input.";
                return false;
            }

            byte[] derBytes;
            try
            {
                derBytes = Convert.FromBase64String(base64.Trim());
            }
            catch (FormatException ex)
            {
                message = "Input is not valid Base64: " + ex.Message;
                return false;
            }

            try
            {
                certificate = new X509CertificateParser().ReadCertificate(derBytes);
                if (certificate == null)
                {
                    message = "Decoded bytes are not an X.509 certificate.";
                    return false;
                }

                message = "Certificate parsed.";
                return true;
            }
            catch (Exception ex)
            {
                message = "Decoded bytes are not a valid X.509 certificate: " + ex.Message;
                return false;
            }
        }

        private bool IsIssuerMatch(
            X509Certificate leafCertificate,
            X509Certificate issuerCertificate)
        {
            if (leafCertificate == null ||
                issuerCertificate == null ||
                leafCertificate.IssuerDN == null ||
                issuerCertificate.SubjectDN == null)
            {
                return false;
            }

            return leafCertificate.IssuerDN.Equivalent(issuerCertificate.SubjectDN);
        }

        private string ResolveResponderUrl(X509Certificate leafCertificate)
        {
            if (!string.IsNullOrWhiteSpace(OCSPResponderUrl))
            {
                return OCSPResponderUrl.Trim();
            }

            List<string> urls = ExtractOcspUrlsFromAia(leafCertificate);
            return urls.Count > 0 ? urls[0] : "";
        }

        private List<string> ExtractOcspUrlsFromAia(X509Certificate certificate)
        {
            List<string> urls = new List<string>();
            if (certificate == null)
            {
                return urls;
            }

            Asn1OctetString extension = certificate.GetExtensionValue(
                new Org.BouncyCastle.Asn1.DerObjectIdentifier(AuthorityInformationAccessOid));
            if (extension == null)
            {
                return urls;
            }

            try
            {
                byte[] extensionBytes = extension.GetOctets();
                int offset = 0;
                int sequenceTag;
                int sequenceContentOffset;
                int sequenceContentLength;
                if (!TryReadDerElement(
                        extensionBytes,
                        ref offset,
                        extensionBytes.Length,
                        out sequenceTag,
                        out sequenceContentOffset,
                        out sequenceContentLength) ||
                    sequenceTag != 0x30 ||
                    offset != extensionBytes.Length)
                {
                    return urls;
                }

                int accessOffset = sequenceContentOffset;
                int accessEnd = sequenceContentOffset + sequenceContentLength;
                while (accessOffset < accessEnd)
                {
                    int accessTag;
                    int accessContentOffset;
                    int accessContentLength;
                    if (!TryReadDerElement(
                            extensionBytes,
                            ref accessOffset,
                            accessEnd,
                            out accessTag,
                            out accessContentOffset,
                            out accessContentLength) ||
                        accessTag != 0x30)
                    {
                        return urls;
                    }

                    ParseAccessDescription(
                        extensionBytes,
                        accessContentOffset,
                        accessContentOffset + accessContentLength,
                        urls);
                }
            }
            catch (ArgumentException)
            {
                return urls;
            }

            return urls;
        }

        private void ParseAccessDescription(
            byte[] data,
            int start,
            int end,
            List<string> ocspUrls)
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
                return;
            }

            string accessMethod = DecodeOid(data, oidContentOffset, oidContentLength);
            List<string> urls = new List<string>();
            ScanDerForUriGeneralNames(data, ref offset, end, urls);

            if (string.Equals(accessMethod, OcspAccessMethodOid, StringComparison.Ordinal))
            {
                AddUniqueUrls(ocspUrls, urls);
            }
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
            if (offset >= end)
            {
                return false;
            }

            int lengthByte = data[offset++];
            if ((lengthByte & 0x80) == 0)
            {
                contentLength = lengthByte;
            }
            else
            {
                int lengthBytes = lengthByte & 0x7F;
                if (lengthBytes == 0 || lengthBytes > 4 || offset + lengthBytes > end)
                {
                    return false;
                }

                contentLength = 0;
                for (int i = 0; i < lengthBytes; i++)
                {
                    contentLength = (contentLength << 8) + (data[offset++] & 0xFF);
                }
            }

            if (contentLength < 0 || offset + contentLength > end)
            {
                return false;
            }

            contentOffset = offset;
            offset += contentLength;
            return true;
        }

        private string DecodeOid(byte[] data, int offset, int length)
        {
            if (data == null || length <= 0)
            {
                return "";
            }

            StringBuilder builder = new StringBuilder();
            int first = data[offset];
            builder.Append(first / 40);
            builder.Append('.');
            builder.Append(first % 40);

            long value = 0;
            for (int i = 1; i < length; i++)
            {
                int b = data[offset + i];
                value = (value << 7) + (long)(b & 0x7F);
                if ((b & 0x80) == 0)
                {
                    builder.Append('.');
                    builder.Append(value);
                    value = 0;
                }
            }

            return builder.ToString();
        }

        private string BuildCertificateIdSummary(CertificateID certificateId)
        {
            StringBuilder builder = new StringBuilder();
            builder.AppendLine("STANDARD OCSP CERTIFICATE ID");
            builder.AppendLine();
            builder.AppendLine("Hash Algorithm:");
            builder.AppendLine("SHA-1");
            builder.AppendLine();
            builder.AppendLine("Issuer Name Hash:");
            builder.AppendLine(ToColonHex(certificateId.GetIssuerNameHash()));
            builder.AppendLine();
            builder.AppendLine("Issuer Key Hash:");
            builder.AppendLine(ToColonHex(certificateId.GetIssuerKeyHash()));
            builder.AppendLine();
            builder.AppendLine("Serial Number:");
            builder.AppendLine(ToHexSerial(certificateId.SerialNumber));
            builder.AppendLine();
            builder.AppendLine("Note:");
            builder.AppendLine("SHA-1 is used only for the OCSP CertificateID issuer hashes, not as a statement about the certificate signature algorithm.");
            return builder.ToString().TrimEnd();
        }

        private string BuildRequestSummary(
            X509Certificate leafCertificate,
            X509Certificate issuerCertificate,
            string resolvedResponderUrl,
            CertificateID certificateId,
            int requestSize,
            string finalStatus)
        {
            StringBuilder builder = new StringBuilder();
            builder.AppendLine("Standard OCSP Request");
            builder.AppendLine();
            builder.AppendLine("Status: " + finalStatus);
            builder.AppendLine("Certificate Subject: " + Safe(leafCertificate.SubjectDN == null ? "" : leafCertificate.SubjectDN.ToString()));
            builder.AppendLine("Certificate Issuer: " + Safe(leafCertificate.IssuerDN == null ? "" : leafCertificate.IssuerDN.ToString()));
            builder.AppendLine("Certificate Serial: " + ToHexSerial(leafCertificate.SerialNumber));
            builder.AppendLine("Issuer CA Subject: " + Safe(issuerCertificate.SubjectDN == null ? "" : issuerCertificate.SubjectDN.ToString()));
            builder.AppendLine("Responder URL: " + Safe(resolvedResponderUrl));
            builder.AppendLine("Certificate ID Hash: SHA-1");
            builder.AppendLine("Issuer Name Hash: " + ToColonHex(certificateId.GetIssuerNameHash()));
            builder.AppendLine("Issuer Key Hash: " + ToColonHex(certificateId.GetIssuerKeyHash()));
            builder.AppendLine("Request Count: 1");
            builder.AppendLine("Nonce: Not Included");
            builder.AppendLine("Request DER Size: " + requestSize + " bytes");
            if (string.IsNullOrWhiteSpace(resolvedResponderUrl))
            {
                builder.AppendLine();
                builder.AppendLine("OCSP responder URL not found. The request bytes were still generated, but a client component would need a responder URL before it can query a responder.");
            }

            return builder.ToString().TrimEnd();
        }

        private void FinishError(
            string errorStatus,
            string message)
        {
            FinishError(errorStatus, message, null, null, "-", null, 0);
        }

        private void FinishError(
            string errorStatus,
            string message,
            X509Certificate leafCertificate,
            X509Certificate issuerCertificate,
            string resolvedResponderUrl,
            CertificateID certificateId,
            int requestSize)
        {
            Status = errorStatus;
            OCSPRequestDerBase64 = "";
            ResponderUrl = Safe(resolvedResponderUrl).Equals("-") ? "" : Safe(resolvedResponderUrl);
            CertificateIDSummary = certificateId == null
                ? ""
                : BuildCertificateIdSummary(certificateId);
            RequestSummary = "Standard OCSP Request" + Environment.NewLine +
                "Status: " + errorStatus + Environment.NewLine +
                "Detail: " + message;

            UpdatePresentation(
                Status,
                leafCertificate == null || leafCertificate.SubjectDN == null ? "-" : leafCertificate.SubjectDN.ToString(),
                issuerCertificate == null || issuerCertificate.SubjectDN == null ? "-" : issuerCertificate.SubjectDN.ToString(),
                ResponderUrl,
                leafCertificate == null ? "-" : ToHexSerial(leafCertificate.SerialNumber),
                certificateId == null ? "-" : "SHA-1",
                certificateId == null ? "-" : ToColonHex(certificateId.GetIssuerNameHash()),
                certificateId == null ? "-" : ToColonHex(certificateId.GetIssuerKeyHash()),
                requestSize > 0 ? requestSize + " bytes" : "-");
        }

        private void UpdatePresentation(
            string presentationStatus,
            string certificateSubject,
            string issuerSubject,
            string presentationResponderUrl,
            string serialNumber,
            string hashAlgorithm,
            string issuerNameHash,
            string issuerKeyHash,
            string requestDerSize)
        {
            presentation.UpdateStatus(
                presentationStatus,
                certificateSubject,
                issuerSubject,
                presentationResponderUrl,
                serialNumber,
                hashAlgorithm,
                issuerNameHash,
                issuerKeyHash,
                requestDerSize);
        }

        private void ResetOutputs()
        {
            OCSPRequestDerBase64 = "";
            ResponderUrl = "";
            CertificateIDSummary = "";
            RequestSummary = "";
            Status = "UNVERIFIED";
        }

        private string ToHexSerial(Org.BouncyCastle.Math.BigInteger serial)
        {
            if (serial == null)
            {
                return "-";
            }

            return serial.ToString(16).ToUpperInvariant();
        }

        private string ToColonHex(byte[] bytes)
        {
            if (bytes == null || bytes.Length == 0)
            {
                return "-";
            }

            StringBuilder builder = new StringBuilder();
            for (int i = 0; i < bytes.Length; i++)
            {
                if (i > 0)
                {
                    builder.Append(":");
                }

                builder.Append(bytes[i].ToString("X2"));
            }

            return builder.ToString();
        }

        private string Safe(string value)
        {
            return string.IsNullOrWhiteSpace(value) ? "-" : value.Trim();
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
