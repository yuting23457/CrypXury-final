using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using CrypTool.Plugins.TLSShared;
using System;
using System.ComponentModel;
using System.IO;
using System.Text;
using System.Windows.Controls;

namespace CrypTool.Plugins.TLS13SessionImport
{
    [PluginInfo(
        "TLS 1.3 Session State Import",
        "Import sensitive TLS 1.3 application keys and IVs for CrypXury educational/testing workflows",
        "TLS13SessionImport/userdoc.xml",
        new[] { "CrypWin/images/default.png" })]
    [ComponentCategory(ComponentCategory.Protocols)]
    public class TLS13SessionImport : ICrypComponent
    {
        private readonly TLS13SessionImportSettings settings =
            new TLS13SessionImportSettings();

        private int negotiatedCipherSuiteCode;
        private byte[] clientApplicationKey;
        private byte[] clientApplicationIv;
        private byte[] serverApplicationKey;
        private byte[] serverApplicationIv;
        private string importStatus;
        private string sessionSummary;

        [PropertyInfo(Direction.OutputData,
            "Negotiated Cipher Suite Code",
            "TLS 1.3 cipher-suite codepoint, currently 0x1301 or 0x1302",
            false)]
        public int NegotiatedCipherSuiteCode
        {
            get { return negotiatedCipherSuiteCode; }
            private set
            {
                negotiatedCipherSuiteCode = value;
                OnPropertyChanged("NegotiatedCipherSuiteCode");
            }
        }

        [PropertyInfo(Direction.OutputData,
            "Client Application Key",
            "Imported TLS 1.3 client application write key",
            false)]
        public byte[] ClientApplicationKey
        {
            get { return clientApplicationKey; }
            private set
            {
                clientApplicationKey = CopyOrEmpty(value);
                OnPropertyChanged("ClientApplicationKey");
            }
        }

        [PropertyInfo(Direction.OutputData,
            "Client Application IV",
            "Imported TLS 1.3 client application static IV",
            false)]
        public byte[] ClientApplicationIV
        {
            get { return clientApplicationIv; }
            private set
            {
                clientApplicationIv = CopyOrEmpty(value);
                OnPropertyChanged("ClientApplicationIV");
            }
        }

        [PropertyInfo(Direction.OutputData,
            "Server Application Key",
            "Imported TLS 1.3 server application write key",
            false)]
        public byte[] ServerApplicationKey
        {
            get { return serverApplicationKey; }
            private set
            {
                serverApplicationKey = CopyOrEmpty(value);
                OnPropertyChanged("ServerApplicationKey");
            }
        }

        [PropertyInfo(Direction.OutputData,
            "Server Application IV",
            "Imported TLS 1.3 server application static IV",
            false)]
        public byte[] ServerApplicationIV
        {
            get { return serverApplicationIv; }
            private set
            {
                serverApplicationIv = CopyOrEmpty(value);
                OnPropertyChanged("ServerApplicationIV");
            }
        }

        [PropertyInfo(Direction.OutputData,
            "Import Status",
            "Session-state import result without secret values",
            false)]
        public string ImportStatus
        {
            get { return importStatus; }
            private set
            {
                importStatus = value ?? "";
                OnPropertyChanged("ImportStatus");
            }
        }

        [PropertyInfo(Direction.OutputData,
            "Session Summary",
            "Non-secret summary of the imported TLS 1.3 session state",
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

            try
            {
                string importPath = ResolveImportPath();
                if (string.IsNullOrWhiteSpace(importPath))
                {
                    throw new ArgumentException("ImportPath is empty.");
                }

                if (!File.Exists(importPath))
                {
                    throw new FileNotFoundException(
                        "Session-state file does not exist.",
                        importPath);
                }

                string fileText = File.ReadAllText(
                    importPath,
                    new UTF8Encoding(false, true));
                TLS13SessionState state =
                    TLS13SessionStateCodec.Parse(fileText);
                TLS13CipherSuite suite =
                    TLS13CipherSuiteInfo.FromCodePoint(
                        state.NegotiatedCipherSuiteCode);
                TLS13CipherSuiteParameters parameters =
                    TLS13CipherSuiteInfo.GetParameters(suite);
                string fullPath = Path.GetFullPath(importPath);
                string summary = BuildSummary(parameters, fullPath, state);

                NegotiatedCipherSuiteCode =
                    state.NegotiatedCipherSuiteCode;
                ClientApplicationKey = state.ClientApplicationKey;
                ClientApplicationIV = state.ClientApplicationIV;
                ServerApplicationKey = state.ServerApplicationKey;
                ServerApplicationIV = state.ServerApplicationIV;
                ImportStatus =
                    "Import succeeded" + Environment.NewLine +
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
                ImportStatus =
                    "TLS 1.3 session-state import failed." +
                    Environment.NewLine + ex.Message;
                SessionSummary =
                    "Import failed. No key or IV values are displayed.";
                GuiLogMessage(
                    "TLS 1.3 session-state import failed: " + ex.Message,
                    NotificationLevel.Error);
                ProgressChanged(1, 1);
            }
        }

        public void Initialize()
        {
        }

        public void PreExecution()
        {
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
            negotiatedCipherSuiteCode = 0;
        }

        public event StatusChangedEventHandler OnPluginStatusChanged;
        public event GuiLogNotificationEventHandler OnGuiLogNotificationOccured;
        public event PluginProgressChangedEventHandler OnPluginProgressChanged;
        public event PropertyChangedEventHandler PropertyChanged;

        private string ResolveImportPath()
        {
            if (string.IsNullOrWhiteSpace(settings.ImportPath))
            {
                return "";
            }

            return Environment.ExpandEnvironmentVariables(
                settings.ImportPath.Trim());
        }

        private static string BuildSummary(
            TLS13CipherSuiteParameters parameters,
            string fullPath,
            TLS13SessionState state)
        {
            return
                "CrypXury TLS 1.3 Session State Import" + Environment.NewLine +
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
                "Imported path: " + fullPath + Environment.NewLine +
                "WARNING: " + TLS13SessionStateCodec.SecurityWarning;
        }

        private void ResetOutputs()
        {
            Clear(clientApplicationKey);
            Clear(clientApplicationIv);
            Clear(serverApplicationKey);
            Clear(serverApplicationIv);
            NegotiatedCipherSuiteCode = 0;
            ClientApplicationKey = new byte[0];
            ClientApplicationIV = new byte[0];
            ServerApplicationKey = new byte[0];
            ServerApplicationIV = new byte[0];
            ImportStatus = "";
            SessionSummary = "";
        }

        private static byte[] CopyOrEmpty(byte[] value)
        {
            if (value == null)
            {
                return new byte[0];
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
