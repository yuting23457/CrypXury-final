using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using CrypTool.Plugins.PKIShared;
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Text;
using System.Windows.Controls;

namespace CrypTool.Plugins.PKICRL
{
    [PluginInfo("PKI CRL", "Issue a certificate revocation list", "PKICRL/userdoc.xml", new[] { "PKICRL/images/PKICRL.png" })]
    [ComponentCategory(ComponentCategory.Protocols)]
    public class PKICRL : ICrypComponent
    {
        private readonly PKICRLSettings settings = new PKICRLSettings();
        private readonly PKICRLPresentation presentation = new PKICRLPresentation();
        private readonly List<RevokedCertificateEntry> revokedCertificates =
            new List<RevokedCertificateEntry>();
        private string crl;
        private string crlList;
        private string status;

        [PropertyInfo(Direction.InputData, "Certificate", "Certificate to revoke", true)]
        public string Certificate { get; set; }

        [PropertyInfo(Direction.InputData, "Revoke Request", "Certificate revocation request", false)]
        public string RevokeRequest { get; set; }

        [PropertyInfo(Direction.OutputData, "CRL", "Certificate revocation list", false)]
        public string CRL
        {
            get => crl;
            private set { crl = value; OnPropertyChanged("CRL"); }
        }

        [PropertyInfo(Direction.OutputData, "CRL List", "Complete CrypXury teaching certificate revocation list", false)]
        public string CRLList
        {
            get => crlList;
            private set { crlList = value; OnPropertyChanged("CRLList"); }
        }

        [PropertyInfo(Direction.OutputData, "Status", "CRL generation status", false)]
        public string Status
        {
            get => status;
            private set { status = value; OnPropertyChanged("Status"); }
        }

        public void Execute()
        {
            Status = "SKIPPED";
            PublishCurrentCrl(Status);

            CertificateInfo certificateInfo;
            string parseMessage;
            bool parsed =
                CrypXuryCertificateParser.TryParse(
                    Certificate,
                    out certificateInfo,
                    out parseMessage);

            if (!parsed)
            {
                Status = IsCertificateNotIssued(Certificate)
                    ? "SKIPPED"
                    : "INVALID CERTIFICATE";
                PublishCurrentCrl(
                    Status,
                    "Certificate cannot be revoked: " + parseMessage);
                return;
            }

            RevokedCertificateEntry existingEntry =
                FindRevokedEntry(certificateInfo.Issuer, certificateInfo.SerialNumber);

            if (string.IsNullOrWhiteSpace(RevokeRequest))
            {
                Status = existingEntry == null
                    ? "NO REQUEST"
                    : "ALREADY REVOKED";
                PublishCurrentCrl(
                    Status,
                    existingEntry == null
                        ? "No revocation request was provided. Certificate not added to CRL."
                        : "Certificate is already present in the CRL. No new entry was added.");
                return;
            }

            RevokeRequestData requestData;
            string requestMessage;
            if (!TryParseRevokeRequest(RevokeRequest, out requestData, out requestMessage))
            {
                Status = "INVALID REQUEST";
                PublishCurrentCrl(Status, requestMessage);
                return;
            }

            if (!"REQUESTED".Equals(requestData.RequestStatus, StringComparison.OrdinalIgnoreCase))
            {
                Status = existingEntry != null
                    ? "ALREADY REVOKED"
                    : ("CANCELLED".Equals(requestData.RequestStatus, StringComparison.OrdinalIgnoreCase)
                        ? "CANCELLED"
                        : "SKIPPED");
                PublishCurrentCrl(
                    Status,
                    existingEntry != null
                        ? "Certificate is already present in the CRL. Cancel Request does not remove a formal revocation."
                        : "Revocation request status is " + Safe(requestData.RequestStatus) + ".");
                return;
            }

            if (!ValuesMatch(requestData.SerialNumber, certificateInfo.SerialNumber))
            {
                Status = "INVALID REQUEST";
                PublishCurrentCrl(
                    Status,
                    "Serial mismatch. Certificate serial is " +
                    Safe(certificateInfo.SerialNumber) +
                    ", request serial is " +
                    Safe(requestData.SerialNumber) + ".");
                return;
            }

            if (!ValuesMatch(requestData.Issuer, certificateInfo.Issuer))
            {
                Status = "INVALID REQUEST";
                PublishCurrentCrl(
                    Status,
                    "Issuer mismatch. Certificate issuer is " +
                    Safe(certificateInfo.Issuer) +
                    ", request issuer is " +
                    Safe(requestData.Issuer) + ".");
                return;
            }

            if (existingEntry != null)
            {
                Status = "ALREADY REVOKED";
                PublishCurrentCrl(
                    Status,
                    "Certificate was already revoked on " +
                    existingEntry.RevocationDateUtc +
                    ". Original reason: " +
                    Safe(existingEntry.RevocationReason) + ".");
                return;
            }

            RevokedCertificateEntry entry = new RevokedCertificateEntry
            {
                SerialNumber = Safe(certificateInfo.SerialNumber),
                Issuer = ResolveIssuer(certificateInfo),
                Subject = Safe(certificateInfo.Subject),
                RevocationDateUtc = DateTime.UtcNow.ToString("o"),
                RevocationReason = Safe(requestData.RevocationReason),
                Requester = Safe(requestData.Requester),
                CertificateFingerprint = Safe(certificateInfo.Fingerprint)
            };

            revokedCertificates.Add(entry);
            Status = "REVOKED";
            PublishCurrentCrl(
                "CRL issued",
                "Certificate added to CRL: " + entry.SerialNumber);
        }

        private bool TryParseRevokeRequest(
            string requestText,
            out RevokeRequestData requestData,
            out string message)
        {
            requestData = new RevokeRequestData();
            message = "";

            if (string.IsNullOrWhiteSpace(requestText))
            {
                message = "Revoke Request input is empty.";
                return false;
            }

            if (requestText.IndexOf(
                    "-----BEGIN CRYPXURY CERTIFICATE REVOCATION REQUEST-----",
                    StringComparison.Ordinal) < 0 ||
                requestText.IndexOf(
                    "-----END CRYPXURY CERTIFICATE REVOCATION REQUEST-----",
                    StringComparison.Ordinal) < 0)
            {
                message = "Revoke Request markers are missing.";
                return false;
            }

            requestData.RequestStatus = ExtractLineValue(requestText, "Request Status");
            requestData.SerialNumber = ExtractLineValue(requestText, "Serial Number");
            requestData.Issuer = ExtractLineValue(requestText, "Issuer");
            requestData.RevocationReason = ExtractLineValue(requestText, "Revocation Reason");
            requestData.Requester = ExtractLineValue(requestText, "Requester");
            requestData.CertificateFingerprint = ExtractLineValue(requestText, "Certificate Fingerprint");

            if (string.IsNullOrWhiteSpace(requestData.RequestStatus))
            {
                message = "Revoke Request is missing Request Status.";
                return false;
            }

            if ("REQUESTED".Equals(requestData.RequestStatus, StringComparison.OrdinalIgnoreCase))
            {
                if (string.IsNullOrWhiteSpace(requestData.SerialNumber))
                {
                    message = "Requested revocation is missing Serial Number.";
                    return false;
                }

                if (string.IsNullOrWhiteSpace(requestData.Issuer))
                {
                    message = "Requested revocation is missing Issuer.";
                    return false;
                }
            }

            message = "Revoke Request parsed.";
            return true;
        }

        private string ExtractLineValue(string text, string fieldName)
        {
            if (string.IsNullOrWhiteSpace(text) || string.IsNullOrWhiteSpace(fieldName))
            {
                return "";
            }

            string marker = fieldName + ":";
            using (StringReader reader = new StringReader(text))
            {
                string line;
                while ((line = reader.ReadLine()) != null)
                {
                    if (line.StartsWith(marker, StringComparison.OrdinalIgnoreCase))
                    {
                        return line.Substring(marker.Length).Trim();
                    }
                }
            }

            return "";
        }

        private bool IsCertificateNotIssued(string text)
        {
            return !string.IsNullOrWhiteSpace(text) &&
                   text.IndexOf(
                       "CERTIFICATE NOT ISSUED",
                       StringComparison.OrdinalIgnoreCase) >= 0;
        }

        private void PublishCurrentCrl(string displayStatus)
        {
            PublishCurrentCrl(displayStatus, "");
        }

        private void PublishCurrentCrl(string displayStatus, string message)
        {
            string lastUpdateUtc = DateTime.UtcNow.ToString("o");
            CRL = BuildLegacyCompatibleCrl(displayStatus, message, lastUpdateUtc);
            CRLList = BuildCrlList(lastUpdateUtc);
            presentation.UpdateStatus(
                displayStatus,
                ResolveDisplayIssuer(),
                lastUpdateUtc,
                revokedCertificates.Count,
                BuildPresentationList());
        }

        private string BuildLegacyCompatibleCrl(
            string currentStatus,
            string message,
            string lastUpdateUtc)
        {
            StringBuilder builder = new StringBuilder();
            builder.AppendLine("-----BEGIN CRYPXURY CRL-----");
            builder.AppendLine("Status: " + Safe(currentStatus));
            builder.AppendLine("Issuer: " + ResolveDisplayIssuer());
            builder.AppendLine("This Update UTC: " + lastUpdateUtc);
            builder.AppendLine("Total Revoked Certificates: " + revokedCertificates.Count);
            if (!string.IsNullOrWhiteSpace(message))
            {
                builder.AppendLine("Message: " + Safe(message));
            }

            if (revokedCertificates.Count == 0)
            {
                builder.AppendLine("Revoked Certificates: None");
            }
            else
            {
                foreach (RevokedCertificateEntry entry in revokedCertificates)
                {
                    builder.AppendLine("Revoked Serial: " + Safe(entry.SerialNumber));
                    builder.AppendLine("Revoked Issuer: " + Safe(entry.Issuer));
                    builder.AppendLine("Revoked Subject: " + Safe(entry.Subject));
                    builder.AppendLine("Revoked Fingerprint: " + Safe(entry.CertificateFingerprint));
                    builder.AppendLine("Revocation Date UTC: " + Safe(entry.RevocationDateUtc));
                    builder.AppendLine("Reason: " + Safe(entry.RevocationReason));
                    builder.AppendLine("Requester: " + Safe(entry.Requester));
                }
            }

            builder.AppendLine("-----END CRYPXURY CRL-----");
            return builder.ToString().TrimEnd();
        }

        private string BuildCrlList(string lastUpdateUtc)
        {
            StringBuilder builder = new StringBuilder();
            builder.AppendLine("===== CRYPXURY CERTIFICATE REVOCATION LIST =====");
            builder.AppendLine("Issuer: " + ResolveDisplayIssuer());
            builder.AppendLine("Last Update UTC: " + lastUpdateUtc);
            builder.AppendLine("Total Revoked Certificates: " + revokedCertificates.Count);
            builder.AppendLine();

            if (revokedCertificates.Count == 0)
            {
                builder.AppendLine("No revoked certificates.");
            }
            else
            {
                for (int i = 0; i < revokedCertificates.Count; i++)
                {
                    RevokedCertificateEntry entry = revokedCertificates[i];
                    builder.AppendLine("[" + (i + 1) + "]");
                    builder.AppendLine("Serial Number: " + Safe(entry.SerialNumber));
                    builder.AppendLine("Issuer: " + Safe(entry.Issuer));
                    builder.AppendLine("Subject: " + Safe(entry.Subject));
                    builder.AppendLine("Revocation Date UTC: " + Safe(entry.RevocationDateUtc));
                    builder.AppendLine("Revocation Reason: " + Safe(entry.RevocationReason));
                    builder.AppendLine("Requester: " + Safe(entry.Requester));
                    builder.AppendLine("Certificate Fingerprint: " + Safe(entry.CertificateFingerprint));
                    builder.AppendLine();
                }
            }

            builder.AppendLine("===== END CRYPXURY CERTIFICATE REVOCATION LIST =====");
            return builder.ToString().TrimEnd();
        }

        private string BuildPresentationList()
        {
            if (revokedCertificates.Count == 0)
            {
                return "No revoked certificates.";
            }

            StringBuilder builder = new StringBuilder();
            for (int i = 0; i < revokedCertificates.Count; i++)
            {
                RevokedCertificateEntry entry = revokedCertificates[i];
                builder.AppendLine((i + 1) + ".");
                builder.AppendLine("Serial: " + Safe(entry.SerialNumber));
                builder.AppendLine("Subject: " + Safe(entry.Subject));
                builder.AppendLine("Reason: " + Safe(entry.RevocationReason));
                builder.AppendLine("Revoked: " + Safe(entry.RevocationDateUtc));
                if (i < revokedCertificates.Count - 1)
                {
                    builder.AppendLine();
                }
            }

            return builder.ToString().TrimEnd();
        }

        private RevokedCertificateEntry FindRevokedEntry(string issuer, string serialNumber)
        {
            foreach (RevokedCertificateEntry entry in revokedCertificates)
            {
                if (ValuesMatch(entry.Issuer, issuer) &&
                    ValuesMatch(entry.SerialNumber, serialNumber))
                {
                    return entry;
                }
            }

            return null;
        }

        private string ResolveDisplayIssuer()
        {
            if (revokedCertificates.Count > 0)
            {
                return Safe(revokedCertificates[revokedCertificates.Count - 1].Issuer);
            }

            return Safe(settings.Issuer);
        }

        private string ResolveIssuer(CertificateInfo certificateInfo)
        {
            return string.IsNullOrWhiteSpace(certificateInfo.Issuer)
                ? settings.Issuer
                : certificateInfo.Issuer.Trim();
        }

        private bool ValuesMatch(string first, string second)
        {
            return Safe(first).Equals(Safe(second), StringComparison.OrdinalIgnoreCase);
        }

        private string Safe(string value)
        {
            return string.IsNullOrWhiteSpace(value)
                ? "-"
                : value.Trim();
        }

        private class RevokeRequestData
        {
            public string RequestStatus { get; set; }
            public string SerialNumber { get; set; }
            public string Issuer { get; set; }
            public string RevocationReason { get; set; }
            public string Requester { get; set; }
            public string CertificateFingerprint { get; set; }
        }

        private class RevokedCertificateEntry
        {
            public string SerialNumber { get; set; }
            public string Issuer { get; set; }
            public string Subject { get; set; }
            public string RevocationDateUtc { get; set; }
            public string RevocationReason { get; set; }
            public string Requester { get; set; }
            public string CertificateFingerprint { get; set; }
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
        private void OnPropertyChanged(string name) => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
    }
}
