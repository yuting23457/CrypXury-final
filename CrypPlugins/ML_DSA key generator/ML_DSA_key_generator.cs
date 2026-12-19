using System;
using System.ComponentModel;
using System.Windows.Controls;
using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Math;
using BcBigInteger = Org.BouncyCastle.Math.BigInteger;

namespace CrypTool.Plugins.ML_DSA_KeyGenerator
{
    [Author("Anonymous", "coredevs@cryptool.org", "CrypTool 2 Team", "https://www.cryptool.org")]
    [PluginInfo("ML_DSA Key Gen", "Generates ML-DSA PrivateKey & PublicKey", "ML_DSA_KeyGenerator/userdoc.xml", new[] { "ML_DSA key generator/Images/ml-dsa.png" })]
    [ComponentCategory(ComponentCategory.ToolsMisc)]
    public class ML_DSA_KeyGenerator : ICrypComponent
    {
        private readonly ML_DSA_KeyGeneratorSettings _settings = new ML_DSA_KeyGeneratorSettings();

        #region IPlugin Members
        public ISettings Settings => _settings;
        public UserControl Presentation => null;
        public void Initialize() { }
        public void Dispose() { }
        public void PreExecution() { }
        public void PostExecution() { }
        public void Stop() { }
        #endregion

        #region Events
        public event StatusChangedEventHandler OnPluginStatusChanged;
        public event GuiLogNotificationEventHandler OnGuiLogNotificationOccured;
        public event PluginProgressChangedEventHandler OnPluginProgressChanged;
        public event PropertyChangedEventHandler PropertyChanged;
        #endregion

        #region Output Properties
        [PropertyInfo(Direction.OutputData, "Private Key", "Generated ML-DSA Private Key")]
        public ML_DSA_KeyGeneratorSettings.PrivateKey PrivateKey { get; set; }

        [PropertyInfo(Direction.OutputData, "Public Key", "Generated ML-DSA Public Key")]
        public ML_DSA_KeyGeneratorSettings.PublicKey PublicKey { get; set; }
        #endregion

        public void Execute()
        {
            try
            {
                // 生成 PrivateKey
                PrivateKey = new ML_DSA_KeyGeneratorSettings.PrivateKey();
                var rnd = new SecureRandom();
                rnd.NextBytes(PrivateKey.rho);
                rnd.NextBytes(PrivateKey.K);
                rnd.NextBytes(PrivateKey.tr);

                for (int i = 0; i < ML_DSA_KeyGeneratorSettings.N; i++)
                {
                    PrivateKey.s1[i] = new BcBigInteger(rnd.Next(0, (int)ML_DSA_KeyGeneratorSettings.Q.IntValue).ToString());
                    PrivateKey.s2[i] = new BcBigInteger(rnd.Next(0, (int)ML_DSA_KeyGeneratorSettings.Q.IntValue).ToString());
                    PrivateKey.t0[i] = new BcBigInteger(rnd.Next(0, (int)ML_DSA_KeyGeneratorSettings.Q.IntValue).ToString());
                }

                // 生成 PublicKey
                PublicKey = new ML_DSA_KeyGeneratorSettings.PublicKey();
                PublicKey.A = ML_DSA_KeyGeneratorSettings.ExpandA(PrivateKey.rho);

                // 觸發通知
                OnPropertyChanged(nameof(PrivateKey));
                OnPropertyChanged(nameof(PublicKey));
                GuiLogMessage("ML-DSA key pair generated.", NotificationLevel.Info);
            }
            catch (Exception ex)
            {
                GuiLogMessage($"Key generation failed: {ex.Message}", NotificationLevel.Error);
            }
        }

        #region Helpers
        private void GuiLogMessage(string message, NotificationLevel level)
        {
            EventsHelper.GuiLogMessage(OnGuiLogNotificationOccured, this, new GuiLogEventArgs(message, this, level));
        }

        private void OnPropertyChanged(string name)
        {
            EventsHelper.PropertyChanged(PropertyChanged, this, new PropertyChangedEventArgs(name));
        }
        #endregion
    }
}
