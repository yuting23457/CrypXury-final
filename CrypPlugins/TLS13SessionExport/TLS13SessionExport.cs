using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using CrypTool.Plugins.TLSShared;
using System;
using System.ComponentModel;
using System.IO;
using System.Text;
using System.Windows.Controls;

namespace CrypTool.Plugins.TLS13SessionExport
{
    [PluginInfo(
        "TLS 1.3 Session State Export",
        "Export sensitive TLS 1.3 application keys and IVs for CrypXury educational/testing workflows",
        "TLS13SessionExport/userdoc.xml",
        new[] { "CrypWin/images/default.png" })]
    [ComponentCategory(ComponentCategory.Protocols)]
    public class TLS13SessionExport : ICrypComponent
    {
        private readonly TLS13SessionExportSettings settings =
            new TLS13SessionExportSettings();

        private byte[] clientApplicationKey;
        private byte[] clientApplicationIv;
        private byte[] serverApplicationKey;
        private byte[] serverApplicationIv;
        private byte[] handshakeTranscriptThroughServerFinished;
        private string exportedFilePath;
        private string exportStatus;
        private string sessionSummary;
        private string lastSuccessfulFingerprint;

        [PropertyInfo(Direction.InputData,
            "Client Application Key",
            "TLS 1.3 client application write key",
            true)]
        public byte[] ClientApplicationKey
        {
            get { return clientApplicationKey; }
            set
            {
                clientApplicationKey = CopyOrNull(value);
                OnPropertyChanged("ClientApplicationKey");
            }
        }

        [PropertyInfo(Direction.InputData,
            "Client Application IV",
            "TLS 1.3 client application static IV",
            true)]
        public byte[] ClientApplicationIV
        {
            get { return clientApplicationIv; }
            set
            {
                clientApplicationIv = CopyOrNull(value);
                OnPropertyChanged("ClientApplicationIV");
            }
        }

        [PropertyInfo(Direction.InputData,
            "Server Application Key",
            "TLS 1.3 server application write key",
            true)]
        public byte[] ServerApplicationKey
        {
            get { return serverApplicationKey; }
            set
            {
                serverApplicationKey = CopyOrNull(value);
                OnPropertyChanged("ServerApplicationKey");
            }
        }

        [PropertyInfo(Direction.InputData,
            "Server Application IV",
            "TLS 1.3 server application static IV",
            true)]
        public byte[] ServerApplicationIV
        {
            get { return serverApplicationIv; }
            set
            {
                serverApplicationIv = CopyOrNull(value);
                OnPropertyChanged("ServerApplicationIV");
            }
        }

        [PropertyInfo(Direction.InputData,
            "Handshake Transcript Through Server Finished",
            "Canonical Handshake transcript used only to resolve the negotiated cipher suite",
            true)]
        public byte[] HandshakeTranscriptThroughServerFinished
        {
            get { return handshakeTranscriptThroughServerFinished; }
            set
            {
                handshakeTranscriptThroughServerFinished = CopyOrNull(value);
                OnPropertyChanged("HandshakeTranscriptThroughServerFinished");
            }
        }

        [PropertyInfo(Direction.OutputData,
            "Exported File Path",
            "Full path of the exported sensitive .cxtls13 file",
            false)]
        public string ExportedFilePath
        {
            get { return exportedFilePath; }
            private set
            {
                exportedFilePath = value ?? "";
                OnPropertyChanged("ExportedFilePath");
            }
        }

        [PropertyInfo(Direction.OutputData,
            "Export Status",
            "Session-state export result without secret values",
            false)]
        public string ExportStatus
        {
            get { return exportStatus; }
            private set
            {
                exportStatus = value ?? "";
                OnPropertyChanged("ExportStatus");
            }
        }

        [PropertyInfo(Direction.OutputData,
            "Session Summary",
            "Non-secret summary of the exported TLS 1.3 session state",
            false)]
        public string SessionSummary
        {
            get { return sessionSummary; }
            private set
            {
                sessionSummary = value ?? "";
                OnPropertyChanged("SessionSummary");
            }
        }

        public ISettings Settings
        {
            get { return settings; }
        }

        public UserControl Presentation
        {
            get { return null; }
        }

        public void Execute()
        {
            ProgressChanged(0, 1);
            if (!HasRequiredInputs())
            {
                return;
            }

            try
            {
                TLS13SessionExportBuildResult result =
                    TLS13SessionExportBuilder.Build(
                        clientApplicationKey,
                        clientApplicationIv,
                        serverApplicationKey,
                        serverApplicationIv,
                        handshakeTranscriptThroughServerFinished);
                string outputDirectory = ResolveOutputDirectory();
                EnsureOutputDirectory(outputDirectory);
                string fullPath = Path.GetFullPath(
                    Path.Combine(outputDirectory, ResolveFileName()));
                string fingerprint = BuildFingerprint(
                    result.FileContent,
                    fullPath);

                bool duplicateSuccessfulWrite =
                    fingerprint == lastSuccessfulFingerprint &&
                    File.Exists(fullPath);
                if (!duplicateSuccessfulWrite)
                {
                    WriteAtomically(
                        fullPath,
                        result.FileContent,
                        settings.OverwriteExistingFile);
                }

                string summary = BuildSummary(
                    result.CipherSuiteParameters,
                    fullPath,
                    result.SessionState);
                lastSuccessfulFingerprint = fingerprint;
                ExportedFilePath = fullPath;
                ExportStatus =
                    "Export succeeded" + Environment.NewLine +
                    "Format: CrypXury TLS 1.3 Session State (.cxtls13)" +
                    Environment.NewLine +
                    "File path: " + fullPath + Environment.NewLine +
                    "WARNING: " + TLS13SessionStateCodec.SecurityWarning;
                SessionSummary = summary;
                ProgressChanged(1, 1);
            }
            catch (Exception ex)
            {
                ResetOutputs();
                ExportStatus =
                    "TLS 1.3 session-state export failed." +
                    Environment.NewLine + ex.Message;
                SessionSummary =
                    "Export failed. No key or IV values are displayed.";
                GuiLogMessage(
                    "TLS 1.3 session-state export failed: " + ex.Message,
                    NotificationLevel.Error);
                ProgressChanged(1, 1);
            }
        }

        public void Initialize()
        {
            lastSuccessfulFingerprint = null;
        }

        public void PreExecution()
        {
            lastSuccessfulFingerprint = null;
        }

        public void PostExecution()
        {
        }

        public void Stop()
        {
        }

        public void Dispose()
        {
            Clear(clientApplicationKey);
            Clear(clientApplicationIv);
            Clear(serverApplicationKey);
            Clear(serverApplicationIv);
            clientApplicationKey = null;
            clientApplicationIv = null;
            serverApplicationKey = null;
            serverApplicationIv = null;
            handshakeTranscriptThroughServerFinished = null;
            lastSuccessfulFingerprint = null;
        }

        public event StatusChangedEventHandler OnPluginStatusChanged;
        public event GuiLogNotificationEventHandler OnGuiLogNotificationOccured;
        public event PluginProgressChangedEventHandler OnPluginProgressChanged;
        public event PropertyChangedEventHandler PropertyChanged;

        private bool HasRequiredInputs()
        {
            return clientApplicationKey != null &&
                clientApplicationKey.Length > 0 &&
                clientApplicationIv != null &&
                clientApplicationIv.Length > 0 &&
                serverApplicationKey != null &&
                serverApplicationKey.Length > 0 &&
                serverApplicationIv != null &&
                serverApplicationIv.Length > 0 &&
                handshakeTranscriptThroughServerFinished != null &&
                handshakeTranscriptThroughServerFinished.Length > 0;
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

        private void EnsureOutputDirectory(string outputDirectory)
        {
            if (string.IsNullOrWhiteSpace(outputDirectory))
            {
                throw new ArgumentException("Output directory is empty.");
            }

            if (Directory.Exists(outputDirectory))
            {
                return;
            }

            if (!settings.CreateDirectoryIfMissing)
            {
                throw new DirectoryNotFoundException(
                    "Output directory does not exist: " + outputDirectory);
            }

            Directory.CreateDirectory(outputDirectory);
        }

        private string ResolveFileName()
        {
            string candidate = settings.FileName;
            if (string.IsNullOrWhiteSpace(candidate))
            {
                candidate = "tls13-session";
            }

            candidate = candidate.Trim();
            foreach (char invalid in Path.GetInvalidFileNameChars())
            {
                candidate = candidate.Replace(invalid, '_');
            }

            if (string.IsNullOrWhiteSpace(candidate))
            {
                candidate = "tls13-session";
            }

            if (!candidate.EndsWith(
                    ".cxtls13",
                    StringComparison.OrdinalIgnoreCase))
            {
                candidate += ".cxtls13";
            }

            return candidate;
        }

        private static void WriteAtomically(
            string fullPath,
            string content,
            bool overwriteExistingFile)
        {
            string directory = Path.GetDirectoryName(fullPath);
            string temporaryPath = Path.Combine(
                directory,
                "." + Path.GetFileName(fullPath) + "." +
                Guid.NewGuid().ToString("N") + ".tmp");

            try
            {
                using (FileStream stream = new FileStream(
                    temporaryPath,
                    FileMode.CreateNew,
                    FileAccess.Write,
                    FileShare.None))
                using (StreamWriter writer = new StreamWriter(
                    stream,
                    new UTF8Encoding(false)))
                {
                    writer.Write(content);
                    writer.Flush();
                    stream.Flush(true);
                }

                if (File.Exists(fullPath))
                {
                    if (!overwriteExistingFile)
                    {
                        throw new IOException(
                            "Output file already exists: " + fullPath);
                    }

                    File.Replace(temporaryPath, fullPath, null);
                }
                else
                {
                    File.Move(temporaryPath, fullPath);
                }
            }
            finally
            {
                if (File.Exists(temporaryPath))
                {
                    File.Delete(temporaryPath);
                }
            }
        }

        private static string BuildFingerprint(string content, string fullPath)
        {
            byte[] bytes = Encoding.UTF8.GetBytes(
                content + "\nExport-Path: " + fullPath);
            return TLS13SessionStateCodec.ToUpperHex(
                TLS13Crypto.Hash(bytes, TLS13HashAlgorithm.Sha256));
        }

        private static string BuildSummary(
            TLS13CipherSuiteParameters parameters,
            string fullPath,
            TLS13SessionState state)
        {
            return
                "CrypXury TLS 1.3 Session State Export" + Environment.NewLine +
                "TLS version: TLS 1.3 (0x0304)" + Environment.NewLine +
                "Cipher suite: " + parameters.Name + " (0x" +
                parameters.CodePoint.ToString("X4") + ")" +
                Environment.NewLine +
                "Client application key length: " +
                state.ClientApplicationKey.Length + " bytes" +
                Environment.NewLine +
                "Client application IV length: " +
                state.ClientApplicationIV.Length + " bytes" +
                Environment.NewLine +
                "Server application key length: " +
                state.ServerApplicationKey.Length + " bytes" +
                Environment.NewLine +
                "Server application IV length: " +
                state.ServerApplicationIV.Length + " bytes" +
                Environment.NewLine +
                "Exported path: " + fullPath + Environment.NewLine +
                "WARNING: " + TLS13SessionStateCodec.SecurityWarning;
        }

        private void ResetOutputs()
        {
            ExportedFilePath = "";
            ExportStatus = "";
            SessionSummary = "";
        }

        private static byte[] CopyOrNull(byte[] value)
        {
            if (value == null)
            {
                return null;
            }

            byte[] result = new byte[value.Length];
            Buffer.BlockCopy(value, 0, result, 0, value.Length);
            return result;
        }

        private static void Clear(byte[] value)
        {
            if (value != null)
            {
                Array.Clear(value, 0, value.Length);
            }
        }

        private void GuiLogMessage(string message, NotificationLevel level)
        {
            EventsHelper.GuiLogMessage(
                OnGuiLogNotificationOccured,
                this,
                new GuiLogEventArgs(message, this, level));
        }

        private void OnPropertyChanged(string name)
        {
            EventsHelper.PropertyChanged(
                PropertyChanged,
                this,
                new PropertyChangedEventArgs(name));
        }

        private void ProgressChanged(double value, double max)
        {
            EventsHelper.ProgressChanged(
                OnPluginProgressChanged,
                this,
                new PluginProgressEventArgs(value, max));
        }
    }
}
