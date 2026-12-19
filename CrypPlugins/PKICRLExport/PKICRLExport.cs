using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using System;
using System.ComponentModel;
using System.IO;
using System.Text;
using System.Windows.Controls;

namespace CrypTool.Plugins.PKICRLExport
{
    [PluginInfo(
        "PKI CRL Export",
        "Export a CrypXury teaching CRL snapshot",
        "PKICRLExport/userdoc.xml",
        new[] { "CrypWin/images/default.png" })]
    [ComponentCategory(ComponentCategory.Protocols)]
    public class PKICRLExport : ICrypComponent
    {
        private const string BeginCrlListMarker = "===== CRYPXURY CERTIFICATE REVOCATION LIST =====";
        private const string EndCrlListMarker = "===== END CRYPXURY CERTIFICATE REVOCATION LIST =====";

        private readonly PKICRLExportSettings settings =
            new PKICRLExportSettings();
        private readonly PKICRLExportPresentation presentation =
            new PKICRLExportPresentation();

        private string exportedFilePath;
        private string exportStatus;
        private string crlSummary;

        [PropertyInfo(Direction.InputData, "CRL List", "Complete CrypXury teaching CRL list to export", true)]
        public string CRLList { get; set; }

        [PropertyInfo(Direction.OutputData, "Exported File Path", "Full path of the exported .cxcrl file", false)]
        public string ExportedFilePath
        {
            get { return exportedFilePath; }
            private set
            {
                exportedFilePath = value;
                OnPropertyChanged("ExportedFilePath");
            }
        }

        [PropertyInfo(Direction.OutputData, "Export Status", "CRL export result", false)]
        public string ExportStatus
        {
            get { return exportStatus; }
            private set
            {
                exportStatus = value;
                OnPropertyChanged("ExportStatus");
            }
        }

        [PropertyInfo(Direction.OutputData, "CRL Summary", "Summary of the exported CRL list", false)]
        public string CRLSummary
        {
            get { return crlSummary; }
            private set
            {
                crlSummary = value;
                OnPropertyChanged("CRLSummary");
            }
        }

        public void Execute()
        {
            ExportedFilePath = "";
            ExportStatus = "";
            CRLSummary = "";
            presentation.UpdateStatus("Exporting", "-", "-", "-");

            try
            {
                CrlSummaryData summary;
                string validationMessage;
                if (!TryValidateCrlList(CRLList, out summary, out validationMessage))
                {
                    Fail(validationMessage);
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

                string fileContent = BuildFileContent(CRLList);
                byte[] bytes = new UTF8Encoding(false).GetBytes(fileContent);
                using (FileStream stream =
                    new FileStream(fullPath, FileMode.Create, FileAccess.Write, FileShare.Read))
                {
                    stream.Write(bytes, 0, bytes.Length);
                }

                ExportedFilePath = fullPath;
                CRLSummary = BuildSummary(summary);
                ExportStatus =
                    "Export succeeded" + Environment.NewLine +
                    "Format: CrypXury CRL (.cxcrl)" + Environment.NewLine +
                    "File path: " + fullPath + Environment.NewLine +
                    CRLSummary;

                presentation.UpdateStatus(
                    "Success",
                    summary.Issuer,
                    summary.TotalRevokedCertificates,
                    fullPath);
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

        private bool TryValidateCrlList(
            string crlList,
            out CrlSummaryData summary,
            out string message)
        {
            summary = new CrlSummaryData();
            message = "";

            if (string.IsNullOrWhiteSpace(crlList))
            {
                message = "CRL List input is empty.";
                return false;
            }

            if (crlList.IndexOf(BeginCrlListMarker, StringComparison.Ordinal) < 0 ||
                crlList.IndexOf(EndCrlListMarker, StringComparison.Ordinal) < 0)
            {
                message = "CRL List markers are missing.";
                return false;
            }

            summary.Issuer = ExtractLineValue(crlList, "Issuer");
            summary.LastUpdateUtc = ExtractLineValue(crlList, "Last Update UTC");
            summary.TotalRevokedCertificates =
                ExtractLineValue(crlList, "Total Revoked Certificates");

            if (string.IsNullOrWhiteSpace(summary.TotalRevokedCertificates))
            {
                message = "CRL List is missing Total Revoked Certificates.";
                return false;
            }

            int total;
            if (!int.TryParse(summary.TotalRevokedCertificates, out total) || total < 0)
            {
                message = "Total Revoked Certificates is invalid.";
                return false;
            }

            message = "CRL List parsed.";
            return true;
        }

        private string BuildFileContent(string crlList)
        {
            if (!settings.IncludeMetadataHeader)
            {
                return crlList;
            }

            return
                "-----BEGIN CRYPXURY CRL FILE-----" + Environment.NewLine +
                "Format Version: 1" + Environment.NewLine +
                "Created UTC: " + DateTime.UtcNow.ToString("o") + Environment.NewLine +
                "Original Content Type: CrypXury Teaching CRL List" + Environment.NewLine +
                Environment.NewLine +
                "-----BEGIN CRL CONTENT-----" + Environment.NewLine +
                crlList + Environment.NewLine +
                "-----END CRL CONTENT-----" + Environment.NewLine +
                Environment.NewLine +
                "-----END CRYPXURY CRL FILE-----" + Environment.NewLine;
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
            string candidate = settings.FileName;
            if (string.IsNullOrWhiteSpace(candidate))
            {
                candidate = "crl";
            }

            candidate = SanitizeFileName(candidate.Trim());
            if (!candidate.EndsWith(".cxcrl", StringComparison.OrdinalIgnoreCase))
            {
                candidate += ".cxcrl";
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
                ? "crl.cxcrl"
                : fileName;
        }

        private string BuildSummary(CrlSummaryData summary)
        {
            return
                "Issuer: " + Safe(summary.Issuer) + Environment.NewLine +
                "Last Update UTC: " + Safe(summary.LastUpdateUtc) + Environment.NewLine +
                "Total Revoked Certificates: " + Safe(summary.TotalRevokedCertificates);
        }

        private string ExtractLineValue(string text, string label)
        {
            if (string.IsNullOrWhiteSpace(text) || string.IsNullOrWhiteSpace(label))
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
            ExportedFilePath = "";
            CRLSummary = message;
            ExportStatus = "Export failed" + Environment.NewLine + message;
            presentation.UpdateStatus("Failed", "-", "-", "-");
        }

        private string Safe(string value)
        {
            return string.IsNullOrWhiteSpace(value)
                ? "-"
                : value.Trim();
        }

        private class CrlSummaryData
        {
            public string Issuer { get; set; }
            public string LastUpdateUtc { get; set; }
            public string TotalRevokedCertificates { get; set; }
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
