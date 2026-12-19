using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using System;
using System.ComponentModel;
using System.Text.RegularExpressions;
using System.Windows.Controls;

namespace CrypTool.Plugins.PKIOCSP
{
    [PluginInfo("PKI OCSP", "Check certificate status online", "PKIOCSP/userdoc.xml", new[] { "PKIOCSP/images/PKIOCSP.png" })]
    [ComponentCategory(ComponentCategory.Protocols)]
    public class PKIOCSP : ICrypComponent
    {
        private readonly PKIOCSPSettings settings = new PKIOCSPSettings();
        private readonly PKIOCSPPresentation presentation = new PKIOCSPPresentation();
        private string response;
        private string status;

        [PropertyInfo(Direction.InputData, "Certificate", "Certificate to check", true)]
        public string Certificate { get; set; }

        [PropertyInfo(Direction.InputData, "CRL", "Certificate revocation list", false)]
        public string CRL { get; set; }

        [PropertyInfo(Direction.OutputData, "OCSP Response", "OCSP response", false)]
        public string OCSPResponse
        {
            get => response;
            private set { response = value; OnPropertyChanged("OCSPResponse"); }
        }

        [PropertyInfo(Direction.OutputData, "Certificate Status", "GOOD, REVOKED, or UNKNOWN", false)]
        public string CertificateStatus
        {
            get => status;
            private set { status = value; OnPropertyChanged("CertificateStatus"); }
        }

        public void Execute()
        {
            CertificateStatus = "UNKNOWN";
            OCSPResponse = "";
            presentation.UpdateStatus(CertificateStatus, "-");

            if (IsCertificateNotIssued(Certificate))
            {
                OCSPResponse =
                    "-----BEGIN CRYPXURY OCSP RESPONSE-----\n" +
                    "Responder: " + settings.Responder + "\n" +
                    "Produced At UTC: " + DateTime.UtcNow.ToString("o") + "\n" +
                    "Serial Number: \n" +
                    "Certificate Status: UNKNOWN\n" +
                    "Evidence: Certificate not issued\n" +
                    "-----END CRYPXURY OCSP RESPONSE-----";
                presentation.UpdateStatus(CertificateStatus, "-");
                return;
            }

            string serial = ExtractLineValue(Certificate, "Serial Number");
            string lifecycleStatus = ExtractLineValue(Certificate, "Lifecycle Status");
            string evidence;

            if (string.IsNullOrWhiteSpace(serial))
            {
                CertificateStatus = "UNKNOWN";
                evidence = "Unable to parse certificate";
            }
            else if (lifecycleStatus.Equals("REVOKED", StringComparison.OrdinalIgnoreCase))
            {
                CertificateStatus = "REVOKED";
                evidence = "Certificate lifecycle";
            }
            else if (!string.IsNullOrWhiteSpace(CRL) &&
                     CRL.IndexOf("Revoked Serial: " + serial, StringComparison.OrdinalIgnoreCase) >= 0)
            {
                CertificateStatus = "REVOKED";
                evidence = "CRL serial match";
            }
            else
            {
                CertificateStatus = "GOOD";
                evidence = "No revocation evidence";
            }

            OCSPResponse =
                "-----BEGIN CRYPXURY OCSP RESPONSE-----\n" +
                "Responder: " + settings.Responder + "\n" +
                "Produced At UTC: " + DateTime.UtcNow.ToString("o") + "\n" +
                "Serial Number: " + serial + "\n" +
                "Certificate Status: " + CertificateStatus + "\n" +
                "Evidence: " + evidence + "\n" +
                "-----END CRYPXURY OCSP RESPONSE-----";
            presentation.UpdateStatus(CertificateStatus, string.IsNullOrEmpty(serial) ? "-" : serial);
        }

        private string ExtractLineValue(string text, string fieldName)
        {
            if (string.IsNullOrWhiteSpace(text)) return "";
            Match match = Regex.Match(text, "^" + Regex.Escape(fieldName) + @":\s*(?<value>.*)$", RegexOptions.Multiline);
            return match.Success ? match.Groups["value"].Value.Trim() : "";
        }

        private bool IsCertificateNotIssued(string text)
        {
            return !string.IsNullOrWhiteSpace(text) &&
                   text.IndexOf(
                       "CERTIFICATE NOT ISSUED",
                       StringComparison.OrdinalIgnoreCase) >= 0;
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
