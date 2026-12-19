using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using System;
using System.ComponentModel;
using System.IO;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Windows.Controls;

namespace CrypTool.Plugins.PKIStandardCertificateExport
{
    [PluginInfo(
        "PKI Standard Certificate Export",
        "Export a real X.509 certificate in DER, CER, or PEM format",
        "PKIStandardCertificateExport/userdoc.xml",
        new[] { "CrypWin/images/default.png" })]
    [ComponentCategory(ComponentCategory.Protocols)]
    public class PKIStandardCertificateExport : ICrypComponent
    {
        private readonly PKIStandardCertificateExportSettings settings =
            new PKIStandardCertificateExportSettings();
        private readonly PKIStandardCertificateExportPresentation presentation =
            new PKIStandardCertificateExportPresentation();

        private string exportedFilePath;
        private string exportStatus;
        private string certificateSummary;

        [PropertyInfo(Direction.InputData, "X.509 DER Base64", "Standard X.509 DER certificate encoded as Base64", true)]
        public string StandardCertificateDerBase64 { get; set; }

        [PropertyInfo(Direction.OutputData, "Exported File Path", "Full path of the exported standard certificate file", false)]
        public string ExportedFilePath
        {
            get { return exportedFilePath; }
            private set
            {
                exportedFilePath = value;
                OnPropertyChanged("ExportedFilePath");
            }
        }

        [PropertyInfo(Direction.OutputData, "Export Status", "Export result and validation details", false)]
        public string ExportStatus
        {
            get { return exportStatus; }
            private set
            {
                exportStatus = value;
                OnPropertyChanged("ExportStatus");
            }
        }

        [PropertyInfo(Direction.OutputData, "Certificate Summary", "Summary of the exported X.509 certificate", false)]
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
            ExportedFilePath = "";
            ExportStatus = "";
            CertificateSummary = "";
            presentation.UpdateStatus("Exporting", "-", "-", "-", GetFormatText(), "-", "");

            try
            {
                if (string.IsNullOrWhiteSpace(StandardCertificateDerBase64))
                {
                    Fail("INVALID X.509 CERTIFICATE", "X.509 DER Base64 input is empty.");
                    return;
                }

                byte[] derBytes;
                try
                {
                    derBytes = Convert.FromBase64String(StandardCertificateDerBase64.Trim());
                }
                catch (FormatException ex)
                {
                    Fail("INVALID X.509 CERTIFICATE", "Input is not valid Base64: " + ex.Message);
                    return;
                }

                X509Certificate2 certificate;
                try
                {
                    certificate = new X509Certificate2(derBytes);
                }
                catch (CryptographicException ex)
                {
                    Fail("INVALID X.509 CERTIFICATE", "Base64 decoded bytes are not a valid X.509 certificate: " + ex.Message);
                    return;
                }

                string outputDirectory = ResolveOutputDirectory();
                if (string.IsNullOrWhiteSpace(outputDirectory))
                {
                    Fail("EXPORT FAILED", "Output directory is empty.");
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
                        Fail("EXPORT FAILED", "Output directory does not exist: " + outputDirectory);
                        return;
                    }
                }

                string fileName = ResolveFileName();
                string fullPath = Path.Combine(outputDirectory, fileName);

                if (File.Exists(fullPath) && !settings.OverwriteExistingFile)
                {
                    Fail("EXPORT FAILED", "Output file already exists: " + fullPath);
                    return;
                }

                if (settings.ExportFormat ==
                    PKIStandardCertificateExportSettings.StandardExportFormat.PEM)
                {
                    File.WriteAllText(
                        fullPath,
                        BuildPem(derBytes),
                        new UTF8Encoding(false));
                }
                else
                {
                    File.WriteAllBytes(fullPath, derBytes);
                }

                ExportedFilePath = fullPath;
                CertificateSummary = BuildCertificateSummary(certificate);
                ExportStatus =
                    "Export succeeded" + Environment.NewLine +
                    "Format: " + GetFormatText() + Environment.NewLine +
                    "File path: " + fullPath + Environment.NewLine +
                    CertificateSummary;

                presentation.UpdateStatus(
                    "Success",
                    certificate.Subject,
                    certificate.Issuer,
                    certificate.SerialNumber,
                    GetFormatText(),
                    fullPath,
                    CertificateSummary);
            }
            catch (UnauthorizedAccessException ex)
            {
                Fail("EXPORT FAILED", "Access denied: " + ex.Message);
            }
            catch (IOException ex)
            {
                Fail("EXPORT FAILED", "File I/O error: " + ex.Message);
            }
            catch (ArgumentException ex)
            {
                Fail("EXPORT FAILED", "Invalid path or file name: " + ex.Message);
            }
            catch (CryptographicException ex)
            {
                Fail("INVALID X.509 CERTIFICATE", "Certificate validation failed: " + ex.Message);
            }
            catch (Exception ex)
            {
                Fail("EXPORT FAILED", ex.Message);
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
            string candidate = settings.FileName;
            if (string.IsNullOrWhiteSpace(candidate))
            {
                candidate = "certificate";
            }

            candidate = SanitizeFileName(candidate.Trim());
            string extension = GetExtension();

            if (!candidate.EndsWith(extension, StringComparison.OrdinalIgnoreCase))
            {
                candidate += extension;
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
                ? "certificate"
                : fileName;
        }

        private string GetExtension()
        {
            switch (settings.ExportFormat)
            {
                case PKIStandardCertificateExportSettings.StandardExportFormat.CER:
                    return ".cer";

                case PKIStandardCertificateExportSettings.StandardExportFormat.PEM:
                    return ".pem";

                default:
                    return ".der";
            }
        }

        private string GetFormatText()
        {
            switch (settings.ExportFormat)
            {
                case PKIStandardCertificateExportSettings.StandardExportFormat.CER:
                    return "CER Certificate (.cer)";

                case PKIStandardCertificateExportSettings.StandardExportFormat.PEM:
                    return "PEM Certificate (.pem)";

                default:
                    return "DER Certificate (.der)";
            }
        }

        private string BuildPem(byte[] derBytes)
        {
            string base64 = Convert.ToBase64String(derBytes);
            StringBuilder builder = new StringBuilder();
            builder.AppendLine("-----BEGIN CERTIFICATE-----");

            for (int index = 0; index < base64.Length; index += 64)
            {
                int length = Math.Min(64, base64.Length - index);
                builder.AppendLine(base64.Substring(index, length));
            }

            builder.AppendLine("-----END CERTIFICATE-----");
            return builder.ToString();
        }

        private string BuildCertificateSummary(X509Certificate2 certificate)
        {
            return
                "Subject: " + Safe(certificate.Subject) + Environment.NewLine +
                "Issuer: " + Safe(certificate.Issuer) + Environment.NewLine +
                "Serial Number: " + Safe(certificate.SerialNumber) + Environment.NewLine +
                "Not Before: " + certificate.NotBefore.ToUniversalTime().ToString("u") + Environment.NewLine +
                "Not After: " + certificate.NotAfter.ToUniversalTime().ToString("u") + Environment.NewLine +
                "Signature Algorithm: " + Safe(certificate.SignatureAlgorithm.FriendlyName) + Environment.NewLine +
                "Public Key Algorithm: " + Safe(certificate.PublicKey.Oid.FriendlyName) + Environment.NewLine +
                "Extensions Count: " + certificate.Extensions.Count;
        }

        private void Fail(string status, string message)
        {
            ExportedFilePath = "";
            CertificateSummary = "";
            ExportStatus = status + Environment.NewLine + message;
            presentation.UpdateStatus(
                status,
                "-",
                "-",
                "-",
                GetFormatText(),
                "-",
                ExportStatus);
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
