using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using System.ComponentModel;
using System.Windows.Controls;

namespace CrypTool.Plugins.KerberosReplaySimulator
{
    [Author(
        "CrypXury",
        "CrypXury",
        "CrypXury",
        "https://cryptool.org")]

    [PluginInfo(
        "Kerberos Replay Simulator",
        "Interactive teaching simulation of Kerberos replay protection",
        "KerberosReplaySimulator/userdoc.xml",
        new[] { "CrypWin/images/default.png" })]

    [ComponentCategory(ComponentCategory.Protocols)]

    public class KerberosReplaySimulator : ICrypComponent
    {
        // ============================================================
        // SETTINGS
        // ============================================================

        private readonly KerberosReplaySimulatorSettings settings =
            new KerberosReplaySimulatorSettings();

        private readonly KerberosReplaySimulatorPresentation presentation =
    new KerberosReplaySimulatorPresentation();

        public ISettings Settings
        {
            get
            {
                return settings;
            }
        }

        // ============================================================
        // PRESENTATION
        // The interactive presentation will be connected next.
        // ============================================================

        public UserControl Presentation
        {
            get
            {
                return presentation;
            }
        }

        // ============================================================
        // EXECUTION
        // ============================================================

        public void PreExecution()
        {
            presentation.Dispatcher.Invoke(new System.Action(() =>
            {
                presentation.Configure(settings.AuthenticatorTimeWindow);
            }));
        }

        public void Execute()
        {
            ProgressChanged(0, 1);

            GuiLogMessage(
                "Kerberos Replay Simulator initialized. " +
                "Authenticator time window: " +
                settings.AuthenticatorTimeWindow +
                " seconds.",
                NotificationLevel.Info);

            ProgressChanged(1, 1);
        }

        public void PostExecution()
        {
        }

        public void Stop()
        {
        }

        public void Initialize()
        {
        }

        public void Dispose()
        {
        }

        // ============================================================
        // EVENTS
        // ============================================================

        public event StatusChangedEventHandler
            OnPluginStatusChanged;

        public event GuiLogNotificationEventHandler
            OnGuiLogNotificationOccured;

        public event PluginProgressChangedEventHandler
            OnPluginProgressChanged;

        public event PropertyChangedEventHandler
            PropertyChanged;

        private void GuiLogMessage(
            string message,
            NotificationLevel level)
        {
            EventsHelper.GuiLogMessage(
                OnGuiLogNotificationOccured,
                this,
                new GuiLogEventArgs(
                    message,
                    this,
                    level));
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