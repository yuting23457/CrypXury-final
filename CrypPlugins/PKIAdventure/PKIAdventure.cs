using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using System;
using System.ComponentModel;
using System.Windows.Controls;

namespace CrypTool.Plugins.PKIAdventure
{
    [Author("CrypXury", "CrypXury", "CrypXury", "https://cryptool.org")]
    [PluginInfo(
        "PKI Adventure",
        "PKI 森林冒險：互動式公鑰基礎建設教學模擬",
        "PKIAdventure/userdoc.xml",
        new[] { "PKIAdventure/Images/bear.png" })]
    [ComponentCategory(ComponentCategory.Protocols)]
    public sealed class PKIAdventure : ICrypComponent
    {
        private readonly PKIAdventureSettings settings;
        private readonly PKIAdventureGameState gameState;
        private readonly PKIAdventurePresentation presentation;

        public PKIAdventure()
        {
            settings = new PKIAdventureSettings();
            gameState = new PKIAdventureGameState();
            presentation = new PKIAdventurePresentation(gameState, settings);
        }

        public ISettings Settings
        {
            get { return settings; }
        }

        public UserControl Presentation
        {
            get { return presentation; }
        }

        public void Execute()
        {
            ProgressChanged(0, 1);
            GuiLogMessage(
                "PKI Adventure is presentation-driven and ready for interaction.",
                NotificationLevel.Info);
            ProgressChanged(1, 1);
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
            presentation.Dispose();
        }

        public event StatusChangedEventHandler OnPluginStatusChanged;
        public event GuiLogNotificationEventHandler OnGuiLogNotificationOccured;
        public event PluginProgressChangedEventHandler OnPluginProgressChanged;
        public event PropertyChangedEventHandler PropertyChanged;

        private void GuiLogMessage(string message, NotificationLevel level)
        {
            EventsHelper.GuiLogMessage(
                OnGuiLogNotificationOccured,
                this,
                new GuiLogEventArgs(message, this, level));
        }

        private void ProgressChanged(double value, double maximum)
        {
            EventsHelper.ProgressChanged(
                OnPluginProgressChanged,
                this,
                new PluginProgressEventArgs(value, maximum));
        }

        private void OnPropertyChanged(string propertyName)
        {
            EventsHelper.PropertyChanged(
                PropertyChanged,
                this,
                new PropertyChangedEventArgs(propertyName));
        }
    }
}
