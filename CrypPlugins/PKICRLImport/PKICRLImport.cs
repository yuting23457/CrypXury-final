using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Text;
using System.Windows.Controls;

namespace CrypTool.Plugins.PKICRLImport
{
    [PluginInfo(
        "PKI CRL Import",
        "Import a CrypXury teaching CRL snapshot",
        "PKICRLImport/userdoc.xml",
        new[] { "CrypWin/images/default.png" })]
    [ComponentCategory(ComponentCategory.Protocols)]
    public class PKICRLImport : ICrypComponent
    {
        private const string BeginFileMarker = "-----BEGIN CRYPXURY CRL FILE-----";
        private const string EndFileMarker = "-----END CRYPXURY CRL FILE-----";
        private const string BeginContentMarker = "-----BEGIN CRL CONTENT-----";
        private const string EndContentMarker = "-----END CRL CONTENT-----";
        private const string BeginCrlListMarker = "===== CRYPXURY CERTIFICATE REVOCATION LIST =====";
        private const string EndCrlListMarker = "===== END CRYPXURY CERTIFICATE REVOCATION LIST =====";

        private readonly PKICRLImportSettings settings =
            new PKICRLImportSettings();
        private readonly PKICRLImportPresentation presentation =
            new PKICRLImportPresentation();

        private string crlList;
        private string crl;
        private string importStatus;
        private string crlSummary;

        [PropertyInfo(Direction.OutputData, "CRL List", "Imported CrypXury teaching CRL list", false)]
        public string CRLList
        {
            get { return crlList; }
            private set
            {
                crlList = value;
                OnPropertyChanged("CRLList");
            }
        }

        [PropertyInfo(Direction.OutputData, "CRL", "Compatibility CRL text for PKIOCSP and PKIVerify", false)]
        public string CRL
        {
            get { return crl; }
            private set
            {
                crl = value;
                OnPropertyChanged("CRL");
            }
        }

        [PropertyInfo(Direction.OutputData, "Import Status", "CRL import result", false)]
        public string ImportStatus
        {
            get { return importStatus; }
            private set
            {
                importStatus = value;
                OnPropertyChanged("ImportStatus");
            }
        }

        [PropertyInfo(Direction.OutputData, "CRL Summary", "Summary of the imported CRL list", false)]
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
            CRLList = "";
            CRL = "";
            ImportStatus = "";
            CRLSummary = "";
            presentation.UpdateStatus("Importing", "-", "-", "-", "No CRL imported.");

            try
            {
                string importPath = ResolveImportPath();
                if (string.IsNullOrWhiteSpace(importPath))
                {
                    Fail("Import file path is empty.");
                    return;
                }

                if (!settings.AutoDetect &&
                    !".cxcrl".Equals(Path.GetExtension(importPath), StringComparison.OrdinalIgnoreCase))
                {
                    Fail("Only CrypXury CRL (.cxcrl) files are supported when Auto Detect is disabled.");
                    return;
                }

                if (!File.Exists(importPath))
                {
                    Fail("Import file does not exist: " + importPath);
                    return;
                }

                string fileText =
                    File.ReadAllText(importPath, new UTF8Encoding(false, true));

                string importedCrlList;
                string wrapperMessage;
                if (!TryExtractCrlList(fileText, out importedCrlList, out wrapperMessage))
                {
                    Fail(wrapperMessage);
                    return;
                }

                CrlData data;
                string parseMessage;
                if (!TryParseCrlList(importedCrlList, out data, out parseMessage))
                {
                    Fail(parseMessage);
                    return;
                }

                CRLList = importedCrlList;
                CRL = BuildCompatibilityCrl(data);
                CRLSummary = BuildSummary(data, fileText);
                ImportStatus =
                    "SUCCESS" + Environment.NewLine +
                    "Format: CrypXury CRL (.cxcrl)" + Environment.NewLine +
                    "File path: " + importPath + Environment.NewLine +
                    "Wrapper: " + wrapperMessage + Environment.NewLine +
                    "Parser: " + parseMessage + Environment.NewLine +
                    CRLSummary;

                presentation.UpdateStatus(
                    "SUCCESS",
                    data.Issuer,
                    data.LastUpdateUtc,
                    data.TotalRevokedCertificates,
                    BuildPresentationList(data));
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

        private bool TryExtractCrlList(
            string fileText,
            out string importedCrlList,
            out string message)
        {
            importedCrlList = "";
            message = "";

            if (string.IsNullOrWhiteSpace(fileText))
            {
                message = "Import file is empty.";
                return false;
            }

            int beginContent = fileText.IndexOf(BeginContentMarker, StringComparison.Ordinal);
            int endContent = fileText.IndexOf(EndContentMarker, StringComparison.Ordinal);

            if (beginContent >= 0 || endContent >= 0)
            {
                int beginFile = fileText.IndexOf(BeginFileMarker, StringComparison.Ordinal);
                int endFile = fileText.IndexOf(EndFileMarker, StringComparison.Ordinal);
                if (beginFile < 0 || endFile < 0)
                {
                    message = "CRYPXURY CRL FILE markers are missing.";
                    return false;
                }

                if (beginContent < 0 || endContent < 0 || endContent <= beginContent)
                {
                    message = "CRL CONTENT markers are missing or malformed.";
                    return false;
                }

                int contentStart = beginContent + BeginContentMarker.Length;
                contentStart = SkipSingleLineBreak(fileText, contentStart);
                importedCrlList = RestoreSingleTrailingLineEnding(
                    fileText.Substring(contentStart, endContent - contentStart));
                message = "CRL content extracted from .cxcrl wrapper.";
                return true;
            }

            if (fileText.IndexOf(BeginCrlListMarker, StringComparison.Ordinal) >= 0 &&
                fileText.IndexOf(EndCrlListMarker, StringComparison.Ordinal) >= 0)
            {
                importedCrlList = fileText;
                message = "Raw CRL List content imported without wrapper.";
                return true;
            }

            message = "Missing CRL CONTENT wrapper and CRL List markers.";
            return false;
        }

        private bool TryParseCrlList(
            string importedCrlList,
            out CrlData data,
            out string message)
        {
            data = new CrlData();
            message = "";

            if (string.IsNullOrWhiteSpace(importedCrlList))
            {
                message = "CRL List content is empty.";
                return false;
            }

            if (importedCrlList.IndexOf(BeginCrlListMarker, StringComparison.Ordinal) < 0 ||
                importedCrlList.IndexOf(EndCrlListMarker, StringComparison.Ordinal) < 0)
            {
                message = "CRL List begin/end markers are missing.";
                return false;
            }

            data.Issuer = ExtractLineValue(importedCrlList, "Issuer");
            data.LastUpdateUtc = ExtractLineValue(importedCrlList, "Last Update UTC");
            data.TotalRevokedCertificates =
                ExtractLineValue(importedCrlList, "Total Revoked Certificates");

            int expectedTotal;
            if (!int.TryParse(data.TotalRevokedCertificates, out expectedTotal) ||
                expectedTotal < 0)
            {
                message = "Total Revoked Certificates is missing or invalid.";
                return false;
            }

            data.Entries = ParseEntries(importedCrlList);
            if (data.Entries.Count != expectedTotal)
            {
                message =
                    "CRL List parsed with warning: expected " +
                    expectedTotal +
                    " entries, found " +
                    data.Entries.Count +
                    ".";
                return true;
            }

            message = "CRL List parsed.";
            return true;
        }

        private List<CrlEntry> ParseEntries(string importedCrlList)
        {
            List<CrlEntry> entries = new List<CrlEntry>();
            CrlEntry current = null;
            using (StringReader reader = new StringReader(importedCrlList))
            {
                string line;
                while ((line = reader.ReadLine()) != null)
                {
                    string trimmed = line.Trim();
                    if (trimmed.StartsWith("[", StringComparison.Ordinal) &&
                        trimmed.EndsWith("]", StringComparison.Ordinal))
                    {
                        if (current != null)
                        {
                            entries.Add(current);
                        }

                        current = new CrlEntry();
                        continue;
                    }

                    if (current == null)
                    {
                        continue;
                    }

                    SetEntryValue(current, trimmed);
                }
            }

            if (current != null)
            {
                entries.Add(current);
            }

            return entries;
        }

        private void SetEntryValue(CrlEntry entry, string line)
        {
            if (line.StartsWith("Serial Number:", StringComparison.OrdinalIgnoreCase))
            {
                entry.SerialNumber = ValueAfterColon(line);
            }
            else if (line.StartsWith("Issuer:", StringComparison.OrdinalIgnoreCase))
            {
                entry.Issuer = ValueAfterColon(line);
            }
            else if (line.StartsWith("Subject:", StringComparison.OrdinalIgnoreCase))
            {
                entry.Subject = ValueAfterColon(line);
            }
            else if (line.StartsWith("Revocation Date UTC:", StringComparison.OrdinalIgnoreCase))
            {
                entry.RevocationDateUtc = ValueAfterColon(line);
            }
            else if (line.StartsWith("Revocation Reason:", StringComparison.OrdinalIgnoreCase))
            {
                entry.RevocationReason = ValueAfterColon(line);
            }
            else if (line.StartsWith("Requester:", StringComparison.OrdinalIgnoreCase))
            {
                entry.Requester = ValueAfterColon(line);
            }
            else if (line.StartsWith("Certificate Fingerprint:", StringComparison.OrdinalIgnoreCase))
            {
                entry.CertificateFingerprint = ValueAfterColon(line);
            }
        }

        private string BuildCompatibilityCrl(CrlData data)
        {
            StringBuilder builder = new StringBuilder();
            builder.AppendLine("===== CRYPXURY CRL COMPATIBILITY OUTPUT =====");
            builder.AppendLine("Issuer: " + Safe(data.Issuer));
            builder.AppendLine("Last Update UTC: " + Safe(data.LastUpdateUtc));
            builder.AppendLine("Total Revoked Certificates: " + Safe(data.TotalRevokedCertificates));

            foreach (CrlEntry entry in data.Entries)
            {
                if (string.IsNullOrWhiteSpace(entry.SerialNumber))
                {
                    continue;
                }

                builder.AppendLine("Revoked Serial: " + Safe(entry.SerialNumber));
                builder.AppendLine("Revoked Issuer: " + Safe(entry.Issuer));
                builder.AppendLine("Revoked Subject: " + Safe(entry.Subject));
                builder.AppendLine("Revocation Date UTC: " + Safe(entry.RevocationDateUtc));
                builder.AppendLine("Reason: " + Safe(entry.RevocationReason));
                builder.AppendLine("Requester: " + Safe(entry.Requester));
            }

            builder.AppendLine("===== END CRYPXURY CRL COMPATIBILITY OUTPUT =====");
            return builder.ToString().TrimEnd();
        }

        private string BuildSummary(CrlData data, string fileText)
        {
            string summary =
                "Issuer: " + Safe(data.Issuer) + Environment.NewLine +
                "Last Update UTC: " + Safe(data.LastUpdateUtc) + Environment.NewLine +
                "Total Revoked Certificates: " + Safe(data.TotalRevokedCertificates);

            if (settings.ShowMetadata)
            {
                summary +=
                    Environment.NewLine +
                    "Format Version: " + Safe(ExtractLineValue(fileText, "Format Version")) + Environment.NewLine +
                    "Created UTC: " + Safe(ExtractLineValue(fileText, "Created UTC"));
            }

            return summary;
        }

        private string BuildPresentationList(CrlData data)
        {
            if (data.Entries.Count == 0)
            {
                return "No revoked certificates.";
            }

            StringBuilder builder = new StringBuilder();
            foreach (CrlEntry entry in data.Entries)
            {
                builder.AppendLine("Serial: " + Safe(entry.SerialNumber));
                builder.AppendLine("Reason: " + Safe(entry.RevocationReason));
                builder.AppendLine("Revocation Date: " + Safe(entry.RevocationDateUtc));
                builder.AppendLine();
            }

            return builder.ToString().TrimEnd();
        }

        private string ResolveImportPath()
        {
            if (string.IsNullOrWhiteSpace(settings.ImportPath))
            {
                return "";
            }

            return Environment.ExpandEnvironmentVariables(settings.ImportPath.Trim());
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

        private string RestoreSingleTrailingLineEnding(string content)
        {
            if (content.EndsWith("\r\n", StringComparison.Ordinal))
            {
                return content.Substring(0, content.Length - 2);
            }

            if (content.EndsWith("\n", StringComparison.Ordinal))
            {
                return content.Substring(0, content.Length - 1);
            }

            return content;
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

        private string ValueAfterColon(string line)
        {
            int index = line.IndexOf(':');
            return index < 0 ? "" : line.Substring(index + 1).Trim();
        }

        private void Fail(string message)
        {
            CRLList = "";
            CRL = "";
            ImportStatus = "Import failed" + Environment.NewLine + message;
            CRLSummary = message;
            presentation.UpdateStatus("Failed", "-", "-", "-", message);
        }

        private string Safe(string value)
        {
            return string.IsNullOrWhiteSpace(value)
                ? "-"
                : value.Trim();
        }

        private class CrlData
        {
            public string Issuer { get; set; }
            public string LastUpdateUtc { get; set; }
            public string TotalRevokedCertificates { get; set; }
            public List<CrlEntry> Entries { get; set; }
        }

        private class CrlEntry
        {
            public string SerialNumber { get; set; }
            public string Issuer { get; set; }
            public string Subject { get; set; }
            public string RevocationDateUtc { get; set; }
            public string RevocationReason { get; set; }
            public string Requester { get; set; }
            public string CertificateFingerprint { get; set; }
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
