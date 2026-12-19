using System;
using System.ComponentModel;
using System.Windows.Controls;
using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;

namespace CrypTool.Plugins.AttackerSimulation
{
    [Author("Anonymous", "coredevs@cryptool.org", "CrypTool 2 Team", "https://www.cryptool.org")]
    [PluginInfo("AttackerSimulation", "Simulates different types of attacks against digital signatures", "AttackerSimulation/userdoc.xml", new[] { "AttackerSimulation/Images/attacker.png" })]
    [ComponentCategory(ComponentCategory.ToolsMisc)]
    public class AttackerSimulation : ICrypComponent
    {
        private readonly AttackerSimulationSettings settings = new AttackerSimulationSettings();

        #region Properties

        [PropertyInfo(Direction.InputData, "Message", "Original message", true)]
        public string Message { get; set; }

        [PropertyInfo(Direction.InputData, "Signature", "Original signature (Hex/Base64)", false)]
        public string Signature { get; set; }

        [PropertyInfo(Direction.InputData, "Algorithm", "Algorithm name (RSA, ECDSA, ML-DSA)", false)]
        public string Algorithm { get; set; }

        [PropertyInfo(Direction.OutputData, "Attacked Message", "Possibly modified message", false)]
        public string AttackedMessage { get; set; }

        [PropertyInfo(Direction.OutputData, "Attacked Signature", "Possibly modified/forged signature", false)]
        public string AttackedSignature { get; set; }

        #endregion

        #region Standard CrypTool Plugin Stuff

        public ISettings Settings => settings;
        public UserControl Presentation => null;
        public void Initialize() { }
        public void Dispose() { }
        public void PreExecution() { }
        public void PostExecution() { }
        public void Stop() { }

        public event StatusChangedEventHandler OnPluginStatusChanged;
        public event GuiLogNotificationEventHandler OnGuiLogNotificationOccured;
        public event PluginProgressChangedEventHandler OnPluginProgressChanged;
        public event PropertyChangedEventHandler PropertyChanged;

        private void GuiLogMessage(string message, NotificationLevel logLevel)
        {
            EventsHelper.GuiLogMessage(OnGuiLogNotificationOccured, this, new GuiLogEventArgs(message, this, logLevel));
        }

        private void OnPropertyChanged(string name)
        {
            EventsHelper.PropertyChanged(PropertyChanged, this, new PropertyChangedEventArgs(name));
        }

        private void ProgressChanged(double value, double max)
        {
            EventsHelper.ProgressChanged(OnPluginProgressChanged, this, new PluginProgressEventArgs(value, max));
        }

        #endregion

        public void Execute()
        {
            ProgressChanged(0, 1);

            try
            {
                AttackedMessage = Message;
                AttackedSignature = Signature;

                switch (settings.SelectedAttack)
                {
                    case AttackMode.Tamper:
                        if (!string.IsNullOrEmpty(Message))
                        {
                            char[] chars = Message.ToCharArray();
                            char original = chars[0];

                            Random rnd = new Random();
                            char newChar;
                            
                            // 只隨機換掉第一個字母，保證不同
                            do
                            {
                                newChar = (char)rnd.Next('A', 'Z' + 1);
                            } while (newChar == original);

                            chars[0] = newChar;
                            AttackedMessage = new string(chars);

                            GuiLogMessage($"Message tampered: '{original}' -> '{newChar}'", NotificationLevel.Warning);
                        }
                        break;

                    case AttackMode.Replay:
                        GuiLogMessage("Replay attack simulated (message/signature unchanged).", NotificationLevel.Info);
                        break;

                    case AttackMode.QuantumSimulated:
                        if (!string.IsNullOrEmpty(Algorithm) &&
                            (Algorithm.ToUpper().Contains("RSA") || Algorithm.ToUpper().Contains("ECDSA")))
                        {
                            if (settings.AttackPower >= 70)
                            {
                                AttackedSignature = "FORGED_SIGNATURE";
                                GuiLogMessage($"Quantum attack succeeded on {Algorithm} (signature forged).", NotificationLevel.Error);
                            }
                            else
                            {
                                GuiLogMessage($"Quantum attack in progress... Power={settings.AttackPower} (not enough to break {Algorithm}).", NotificationLevel.Info);
                            }
                        }
                        else
                        {
                            GuiLogMessage("Quantum attack simulated: ML-DSA resists attack.", NotificationLevel.Info);
                        }
                        break;
                }

                OnPropertyChanged(nameof(AttackedMessage));
                OnPropertyChanged(nameof(AttackedSignature));
            }
            catch (Exception ex)
            {
                GuiLogMessage($"Attacker simulation failed: {ex.Message}", NotificationLevel.Error);
            }

            ProgressChanged(1, 1);
        }
    }

    public enum AttackMode
    {
        Tamper,
        Replay,
        QuantumSimulated
    }
}
