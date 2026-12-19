using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using System;
using System.ComponentModel;
using System.Numerics;
using System.Windows.Controls;

namespace CrypTool.Plugins.DiffieHellmanKeyExchange
{
    [Author("Anonymous", "coredevs@cryptool.org", "CrypTool 2 Team", "https://www.cryptool.org")]
    [PluginInfo("DiffieHellmanKeyExchange.Properties.Resources", "PluginCaption", "PluginTooltip", "DiffieHellmanKeyExchange/userdoc.xml", new[] { "DiffieHellmanKeyExchange/images/DH.png" })]
    [ComponentCategory(ComponentCategory.Protocols)]
    public class DiffieHellmanKeyExchange : ICrypComponent, IPlugin
    {
        [PropertyInfo(Direction.InputData, "Prime (p)", "The prime number used in the key exchange.")]
        public BigInteger Prime { get; set; }

        [PropertyInfo(Direction.InputData, "Generator (g)", "The generator used in the key exchange.")]
        public BigInteger Generator { get; set; }

        [PropertyInfo(Direction.InputData, "Alice's Secret (q)", "Alice's private key.")]
        public BigInteger AliceSecret { get; set; }

        [PropertyInfo(Direction.InputData, "Bob's Secret (r)", "Bob's private key.")]
        public BigInteger BobSecret { get; set; }

        [PropertyInfo(Direction.OutputData, "Alice's Shared Secret", "The shared secret calculated by Alice.")]
        public BigInteger AliceSharedSecret { get; private set; }

        [PropertyInfo(Direction.OutputData, "Bob's Shared Secret", "The shared secret calculated by Bob.")]
        public BigInteger BobSharedSecret { get; private set; }

        private readonly DiffieHellmanKeyExchangeSettings _settings;

        public DiffieHellmanKeyExchange()
        {
            _settings = new DiffieHellmanKeyExchangeSettings();
        }

        public ISettings Settings => _settings;

        public UserControl Presentation => null; // Implement a UserControl if necessary

        public void PreExecution()
        {
            // Add pre-execution code here if needed
        }

        public void Execute()
        {
            try
            {
                // Calculate public keys
                BigInteger alicePublicKey = BigInteger.ModPow(Generator, AliceSecret, Prime);
                BigInteger bobPublicKey = BigInteger.ModPow(Generator, BobSecret, Prime);

                GuiLogMessage($"Alice's Public Key: {alicePublicKey}", NotificationLevel.Info);
                GuiLogMessage($"Bob's Public Key: {bobPublicKey}", NotificationLevel.Info);

                // Calculate shared secrets
                AliceSharedSecret = BigInteger.ModPow(bobPublicKey, AliceSecret, Prime);
                BobSharedSecret = BigInteger.ModPow(alicePublicKey, BobSecret, Prime);

                OnPropertyChanged(nameof(AliceSharedSecret));
                OnPropertyChanged(nameof(BobSharedSecret));

                // Update progress
                OnPluginProgressChanged?.Invoke(this, new PluginProgressEventArgs(1.0, 1.0)); // 100% completed

                // Update status
                OnPluginStatusChanged?.Invoke(this, new StatusEventArgs(StatusChangedMode.Presentation)); // 使用 Presentation 作為完成狀態的替代
            }
            catch (Exception ex)
            {
                GuiLogMessage($"Error in Diffie-Hellman Key Exchange component: {ex.Message}", NotificationLevel.Error);
            }
        }

        public void PostExecution()
        {
            // Add post-execution code here if needed
        }

        public void Stop()
        {
            // Add stopping code here if needed
        }

        public void Initialize()
        {
            // Add initialization code here if needed
        }

        public void Dispose()
        {
            // Add disposal code here if needed
        }

        public event PropertyChangedEventHandler PropertyChanged;
        protected void OnPropertyChanged(string name)
        {
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
        }

        public event PluginProgressChangedEventHandler OnPluginProgressChanged;
        public event StatusChangedEventHandler OnPluginStatusChanged;

        public void GuiLogMessage(string message, NotificationLevel logLevel)
        {
            // Implement the GuiLogMessage method to log messages
            // Example:
            // (this as IPluginGuiLog)?.GuiLogMessage(message, logLevel);
        }

        public event GuiLogNotificationEventHandler OnGuiLogNotificationOccured;
    }
}
