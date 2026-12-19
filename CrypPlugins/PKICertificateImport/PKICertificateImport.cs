using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using CrypTool.Plugins.PKIShared;
using System;
using System.ComponentModel;
using System.IO;
using System.Text;
using System.Windows.Controls;

namespace CrypTool.Plugins.PKICertificateImport
{
    [PluginInfo(
        "PKI Certificate Import",
        "Import a CrypXury certificate from a .cxcert file",
        "PKICertificateImport/userdoc.xml",
        new[] { "CrypWin/images/default.png" })]
    [ComponentCategory(ComponentCategory.Protocols)]
    public class PKICertificateImport : ICrypComponent
    {
        private const string BeginFileMarker = "-----BEGIN CRYPXURY CERTIFICATE FILE-----";
        private const string EndFileMarker = "-----END CRYPXURY CERTIFICATE FILE-----";
        private const string BeginContentMarker = "-----BEGIN CERTIFICATE CONTENT-----";
        private const string EndContentMarker = "-----END CERTIFICATE CONTENT-----";

        private readonly PKICertificateImportSettings settings =
            new PKICertificateImportSettings();
        private readonly PKICertificateImportPresentation presentation =
            new PKICertificateImportPresentation();

        private string certificate;
        private string importStatus;
        private string certificateSummary;

        [PropertyInfo(Direction.OutputData, "Certificate", "Imported CrypXury certificate text", false)]
        public string Certificate
        {
            get { return certificate; }
            private set
            {
                certificate = value;
                OnPropertyChanged("Certificate");
            }
        }

        [PropertyInfo(Direction.OutputData, "Import Status", "Import result and reason", false)]
        public string ImportStatus
        {
            get { return importStatus; }
            private set
            {
                importStatus = value;
                OnPropertyChanged("ImportStatus");
            }
        }

        [PropertyInfo(Direction.OutputData, "Certificate Summary", "Summary of the imported certificate", false)]
        public string CertificateSummary
        {
            get { return certificateSummary; }
            private set
            {
                certificateSummary = value;
                OnPropertyChanged("CertificateSummary");
            }
        }

        public void Execute()
        {
            Certificate = "";
            ImportStatus = "";
            CertificateSummary = "";
            presentation.UpdateStatus("Importing", "-", "-", "-", "-", "-", "");

            try
            {
                string importPath = ResolveImportPath();
                if (string.IsNullOrWhiteSpace(importPath))
                {
                    Fail("Import file path is empty.");
                    return;
                }

                if (settings.AutoDetect &&
                    !".cxcert".Equals(Path.GetExtension(importPath), StringComparison.OrdinalIgnoreCase))
                {
                    Fail("Only CrypXury Certificate (.cxcert) files are supported.");
                    return;
                }

                if (!File.Exists(importPath))
                {
                    Fail("Import file does not exist: " + importPath);
                    return;
                }

                string fileText =
                    File.ReadAllText(importPath, new UTF8Encoding(false, true));

                string certificateText;
                string wrapperMessage;
                if (!TryExtractCertificateContent(fileText, out certificateText, out wrapperMessage))
                {
                    Fail(wrapperMessage);
                    return;
                }

                CertificateInfo info;
                string parseMessage;
                bool parsed =
                    CrypXuryCertificateParser.TryParse(
                        certificateText,
                        out info,
                        out parseMessage);

                if (!parsed)
                {
                    Fail("Imported certificate content is invalid: " + parseMessage);
                    return;
                }

                Certificate = certificateText;
                CertificateSummary = BuildSummary(info, parseMessage, fileText);
                ImportStatus =
                    "Import succeeded" + Environment.NewLine +
                    "Format: CrypXury Certificate (.cxcert)" + Environment.NewLine +
                    "Subject: " + Safe(info.Subject) + Environment.NewLine +
                    "Issuer: " + Safe(info.Issuer) + Environment.NewLine +
                    "Serial Number: " + Safe(info.SerialNumber) + Environment.NewLine +
                    "Lifecycle Status: " + Safe(info.LifecycleStatus) + Environment.NewLine +
                    "File path: " + importPath + Environment.NewLine +
                    "Parser notes: " + parseMessage;

                presentation.UpdateStatus(
                    "Success",
                    info.Subject,
                    info.Issuer,
                    info.SerialNumber,
                    info.LifecycleStatus,
                    importPath,
                    CertificateSummary);
            }
            catch (DecoderFallbackException ex)
            {
                Fail("The file is not valid UTF-8 text: " + ex.Message);
            }
            catch (UnauthorizedAccessException ex)
            {
                Fail("Access denied: " + ex.Message);
            }
            catch (IOException ex)
            {
                Fail("File I/O error: " + ex.Message);
            }
            catch (ArgumentException ex)
            {
                Fail("Invalid path: " + ex.Message);
            }
            catch (Exception ex)
            {
                Fail("Import failed: " + ex.Message);
            }
        }

        private string ResolveImportPath()
        {
            if (string.IsNullOrWhiteSpace(settings.ImportPath))
            {
                return "";
            }

            return Environment.ExpandEnvironmentVariables(settings.ImportPath.Trim());
        }

        private bool TryExtractCertificateContent(
            string fileText,
            out string certificateText,
            out string message)
        {
            certificateText = "";
            message = "";

            if (string.IsNullOrWhiteSpace(fileText))
            {
                message = "Import file is empty.";
                return false;
            }

            int beginFile = fileText.IndexOf(BeginFileMarker, StringComparison.Ordinal);
            if (beginFile < 0)
            {
                message = "Missing CRYPXURY CERTIFICATE FILE begin marker.";
                return false;
            }

            int endFile = fileText.IndexOf(EndFileMarker, beginFile + BeginFileMarker.Length, StringComparison.Ordinal);
            if (endFile < 0)
            {
                message = "Missing CRYPXURY CERTIFICATE FILE end marker.";
                return false;
            }

            int beginContent = fileText.IndexOf(BeginContentMarker, beginFile + BeginFileMarker.Length, StringComparison.Ordinal);
            if (beginContent < 0 || beginContent > endFile)
            {
                message = "Missing CERTIFICATE CONTENT begin marker.";
                return false;
            }

            int contentStart = beginContent + BeginContentMarker.Length;
            contentStart = SkipSingleLineBreak(fileText, contentStart);

            int endContent = fileText.IndexOf(EndContentMarker, contentStart, StringComparison.Ordinal);
            if (endContent < 0 || endContent > endFile)
            {
                message = "Missing CERTIFICATE CONTENT end marker.";
                return false;
            }

            certificateText = RestoreCertificateLineEnding(
                fileText.Substring(contentStart, endContent - contentStart));

            if (string.IsNullOrWhiteSpace(certificateText))
            {
                message = "Certificate content is empty.";
                return false;
            }

            message = "Certificate content extracted from .cxcert wrapper.";
            return true;
        }

        private int SkipSingleLineBreak(string text, int index)
        {
            if (index < text.Length - 1 &&
                text[index] == '\r' &&
                text[index + 1] == '\n')
            {
                return index + 2;
            }

            if (index < text.Length && text[index] == '\n')
            {
                return index + 1;
            }

            return index;
        }

        private string RestoreCertificateLineEnding(string content)
        {
            if (content.EndsWith("\r\n", StringComparison.Ordinal))
            {
                return content.Substring(0, content.Length - 2) + "\n";
            }

            return content;
        }

        private string BuildSummary(
            CertificateInfo info,
            string parseMessage,
            string fileText)
        {
            string summary =
                "Subject: " + Safe(info.Subject) + Environment.NewLine +
                "Issuer: " + Safe(info.Issuer) + Environment.NewLine +
                "Serial Number: " + Safe(info.SerialNumber) + Environment.NewLine +
                "Lifecycle Status: " + Safe(info.LifecycleStatus) + Environment.NewLine +
                "Fingerprint: " + Safe(info.Fingerprint);

            if (settings.ShowMetadata)
            {
                summary +=
                    Environment.NewLine +
                    "Format Version: " + Safe(ExtractLineValue(fileText, "Format Version")) + Environment.NewLine +
                    "Created UTC: " + Safe(ExtractLineValue(fileText, "Created UTC")) + Environment.NewLine +
                    "Parser notes: " + Safe(parseMessage);
            }

            return summary;
        }

        private string ExtractLineValue(string text, string label)
        {
            if (string.IsNullOrEmpty(text) || string.IsNullOrEmpty(label))
            {
                return "";
            }

            string marker = label + ":";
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

        private void Fail(string message)
        {
            Certificate = "";
            ImportStatus = "Import failed" + Environment.NewLine + message;
            CertificateSummary = message;
            presentation.UpdateStatus("Failed", "-", "-", "-", "-", "-", ImportStatus);
        }

        private string Safe(string value)
        {
            return string.IsNullOrWhiteSpace(value)
                ? "-"
                : value.Trim();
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
