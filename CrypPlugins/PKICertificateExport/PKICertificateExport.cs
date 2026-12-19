using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using CrypTool.Plugins.PKIShared;
using System;
using System.ComponentModel;
using System.IO;
using System.Text;
using System.Windows.Controls;

namespace CrypTool.Plugins.PKICertificateExport
{
    [PluginInfo(
        "PKI Certificate Export",
        "Export a CrypXury certificate for use in another template",
        "PKICertificateExport/userdoc.xml",
        new[] { "CrypWin/images/default.png" })]
    [ComponentCategory(ComponentCategory.Protocols)]
    public class PKICertificateExport : ICrypComponent
    {
        private readonly PKICertificateExportSettings settings =
            new PKICertificateExportSettings();
        private readonly PKICertificateExportPresentation presentation =
            new PKICertificateExportPresentation();

        private string exportedFilePath;
        private string exportStatus;

        [PropertyInfo(Direction.InputData, "Certificate", "Certificate to export", true)]
        public string Certificate { get; set; }

        [PropertyInfo(Direction.InputData, "Suggested File Name", "Optional suggested output file name", false)]
        public string SuggestedFileName { get; set; }

        [PropertyInfo(Direction.OutputData, "Exported File Path", "Full path of the exported .cxcert file", false)]
        public string ExportedFilePath
        {
            get => exportedFilePath;
            private set
            {
                exportedFilePath = value;
                OnPropertyChanged("ExportedFilePath");
            }
        }

        [PropertyInfo(Direction.OutputData, "Export Status", "Export result and certificate summary", false)]
        public string ExportStatus
        {
            get => exportStatus;
            private set
            {
                exportStatus = value;
                OnPropertyChanged("ExportStatus");
            }
        }

        public void Execute()
        {
            ExportedFilePath = "";
            ExportStatus = "";
            presentation.UpdateStatus("Exporting", "-", "-", "-", "CrypXury Certificate (.cxcert)", "-", "");

            try
            {
                if (string.IsNullOrWhiteSpace(Certificate))
                {
                    Fail("Certificate input is empty.");
                    return;
                }

                CertificateInfo info;
                string parseMessage;
                bool parsed =
                    CrypXuryCertificateParser.TryParse(
                        Certificate,
                        out info,
                        out parseMessage);

                if (!parsed)
                {
                    Fail(parseMessage);
                    return;
                }

                string outputDirectory = ResolveOutputDirectory();
                if (string.IsNullOrWhiteSpace(outputDirectory))
                {
                    Fail("Output directory is empty.");
                    return;
                }

                if (!Directory.Exists(outputDirectory))
                {
                    if (settings.CreateDirectoryIfMissing)
                    {
                        Directory.CreateDirectory(outputDirectory);
                    }
                    else
                    {
                        Fail("Output directory does not exist: " + outputDirectory);
                        return;
                    }
                }

                string fileName = ResolveFileName();
                string fullPath = Path.Combine(outputDirectory, fileName);

                if (File.Exists(fullPath) && !settings.OverwriteExistingFile)
                {
                    Fail("Output file already exists: " + fullPath);
                    return;
                }

                string fileContent = BuildFileContent(Certificate);

                using (FileStream stream =
                    new FileStream(fullPath, FileMode.Create, FileAccess.Write, FileShare.Read))
                {
                    byte[] bytes =
                        new UTF8Encoding(false).GetBytes(fileContent);
                    stream.Write(bytes, 0, bytes.Length);
                }

                ExportedFilePath = fullPath;
                ExportStatus =
                    "Export succeeded" + Environment.NewLine +
                    "Format: CrypXury Certificate (.cxcert)" + Environment.NewLine +
                    "Subject: " + Safe(info.Subject) + Environment.NewLine +
                    "Issuer: " + Safe(info.Issuer) + Environment.NewLine +
                    "Serial Number: " + Safe(info.SerialNumber) + Environment.NewLine +
                    "Lifecycle Status: " + Safe(info.LifecycleStatus) + Environment.NewLine +
                    "File path: " + fullPath + Environment.NewLine +
                    "Parser notes: " + parseMessage;

                presentation.UpdateStatus(
                    "Success",
                    info.Subject,
                    info.Issuer,
                    info.SerialNumber,
                    "CrypXury Certificate (.cxcert)",
                    fullPath,
                    ExportStatus);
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
                Fail("Invalid path or file name: " + ex.Message);
            }
            catch (Exception ex)
            {
                Fail("Export failed: " + ex.Message);
            }
        }

        private string ResolveOutputDirectory()
        {
            if (!string.IsNullOrWhiteSpace(settings.OutputDirectory))
            {
                return Environment.ExpandEnvironmentVariables(
                    settings.OutputDirectory.Trim());
            }

            return Environment.GetFolderPath(
                Environment.SpecialFolder.MyDocuments);
        }

        private string ResolveFileName()
        {
            string candidate =
                !string.IsNullOrWhiteSpace(SuggestedFileName)
                    ? SuggestedFileName
                    : settings.FileName;

            if (string.IsNullOrWhiteSpace(candidate))
            {
                candidate = "certificate";
            }

            candidate = SanitizeFileName(candidate.Trim());

            if (!candidate.EndsWith(".cxcert", StringComparison.OrdinalIgnoreCase))
            {
                candidate += ".cxcert";
            }

            return candidate;
        }

        private string SanitizeFileName(string fileName)
        {
            foreach (char invalid in Path.GetInvalidFileNameChars())
            {
                fileName = fileName.Replace(invalid, '_');
            }

            return string.IsNullOrWhiteSpace(fileName)
                ? "certificate.cxcert"
                : fileName;
        }

        private string BuildFileContent(string certificate)
        {
            if (!settings.IncludeMetadataHeader)
            {
                return certificate;
            }

            return
                "-----BEGIN CRYPXURY CERTIFICATE FILE-----" + Environment.NewLine +
                "Format Version: 1" + Environment.NewLine +
                "Created UTC: " + DateTime.UtcNow.ToString("o") + Environment.NewLine +
                "Original Content Type: CrypXury X509-like Certificate Text" + Environment.NewLine +
                "-----BEGIN CERTIFICATE CONTENT-----" + Environment.NewLine +
                certificate.TrimEnd() + Environment.NewLine +
                "-----END CERTIFICATE CONTENT-----" + Environment.NewLine +
                "-----END CRYPXURY CERTIFICATE FILE-----" + Environment.NewLine;
        }

        private void Fail(string message)
        {
            ExportedFilePath = "";
            ExportStatus = "Export failed" + Environment.NewLine + message;
            presentation.UpdateStatus(
                "Failed",
                "-",
                "-",
                "-",
                "CrypXury Certificate (.cxcert)",
                "-",
                ExportStatus);
        }

        private string Safe(string value)
        {
            return string.IsNullOrWhiteSpace(value)
                ? "-"
                : value.Trim();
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

        private void OnPropertyChanged(string name)
        {
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
        }
    }
}
