using System;
using System.ComponentModel;
using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Macs;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Utilities.Encoders;
using Hex = Org.BouncyCastle.Utilities.Encoders.Hex;

namespace CrypTool.Plugins.CMAC
{
    [Author("Anonymous", "coredevs@cryptool.org", "CrypTool 2 Team", "https://www.cryptool.org")]
    [PluginInfo("CMAC", "Calculates CMAC using different algorithms", "CMAC/userdoc.xml", new[] { "CMAC/cmac.png" })]
    [ComponentCategory(ComponentCategory.HashFunctions)]
    public class CMAC : ICrypComponent
    {
        #region Data Properties

        [PropertyInfo(Direction.InputData, "Message", "The message to be used for CMAC calculation.")]
        public byte[] Message { get; set; }

        [PropertyInfo(Direction.InputData, "Key", "The secret key for CMAC calculation.")]
        public byte[] Key { get; set; }

        [PropertyInfo(Direction.OutputData, "CMAC Value", "The calculated CMAC value as a hexadecimal string.")]
        public byte[] CMACValue { get; set; }

        #endregion

        #region Settings

        private readonly CMACSettings settings = new CMACSettings();
        public ISettings Settings => settings;

        public System.Windows.Controls.UserControl Presentation => null;

        #endregion

        public event PropertyChangedEventHandler PropertyChanged;
        public event StatusChangedEventHandler OnPluginStatusChanged;
        public event GuiLogNotificationEventHandler OnGuiLogNotificationOccured;
        public event PluginProgressChangedEventHandler OnPluginProgressChanged;

        public void Execute()
        {
            GuiLogMessage($"Starting CMAC calculation with algorithm: {GetAlgorithmName(settings.CMACType)}", NotificationLevel.Info);

            try
            {
                // 檢查是否有提供Message
                if (Message == null || Message.Length == 0)
                {
                    GuiLogMessage("Error: The input message is null or empty.", NotificationLevel.Error);
                    return;
                }

                // 檢查Key是否為null
                if (Key == null || Key.Length == 0)
                {
                    GuiLogMessage("Error: The key is null or empty.", NotificationLevel.Error);
                    return;
                }

                ValidateKeyLength();
                CalculateCMAC();
            }
            catch (Exception ex)
            {
                GuiLogMessage($"Error during CMAC calculation: {ex.Message}", NotificationLevel.Error);
            }
        }

        /// <summary>
        /// Validates the key length based on the selected algorithm
        /// </summary>
        private void ValidateKeyLength()
        {
            int keyLength = Key.Length * 8; // Convert to bits

            switch (settings.CMACType)
            {
                case 0: // AES-CMAC
                    if (keyLength != 128 && keyLength != 192 && keyLength != 256)
                    {
                        throw new ArgumentException("AES-CMAC requires a key length of 128, 192, or 256 bits.");
                    }
                    break;
                case 1: // DES-CMAC
                    if (keyLength != 64)
                    {
                        throw new ArgumentException("DES-CMAC requires a key length of 64 bits.");
                    }
                    break;
                case 2: // TripleDES-CMAC
                    if (keyLength != 128 && keyLength != 192)
                    {
                        throw new ArgumentException("TripleDES-CMAC requires a key length of 128 or 192 bits.");
                    }
                    break;
                default:
                    throw new ArgumentException("Unsupported CMAC algorithm.");
            }

            GuiLogMessage($"Key length validation passed: {keyLength} bits.", NotificationLevel.Info);
        }

        private void CalculateCMAC()
        {
            try
            {
                IBlockCipher cipher = null;

                switch (settings.CMACType)
                {
                    case 0:
                        cipher = new AesEngine();
                        break;
                    case 1:
                        cipher = new DesEngine();
                        break;
                    case 2:
                        cipher = new DesEdeEngine(); // Triple DES
                        break;
                    default:
                        throw new ArgumentException("Unsupported CMAC algorithm.");
                }

                CMac mac = new CMac(cipher);
                mac.Init(new KeyParameter(Key));

                byte[] result = new byte[mac.GetMacSize()];
                mac.BlockUpdate(Message, 0, Message.Length);
                mac.DoFinal(result, 0);

                CMACValue = result;

                OnPropertyChanged(nameof(CMACValue));
                GuiLogMessage($"CMAC calculation completed successfully: {CMACValue}", NotificationLevel.Info);
            }
            catch (Exception ex)
            {
                GuiLogMessage($"Error during CMAC calculation: {ex.Message}", NotificationLevel.Error);
            }
        }

        private string GetAlgorithmName(int cmacType)
        {
            switch (cmacType)
            {
                case 0: return "AES-CMAC";
                case 1: return "DES-CMAC";
                case 2: return "TripleDES-CMAC";
                default: return "Unknown";
            }
        }

        private void OnPropertyChanged(string propertyName)
        {
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(propertyName));
        }

        public void GuiLogMessage(string message, NotificationLevel logLevel)
        {
            OnGuiLogNotificationOccured?.Invoke(this, new GuiLogEventArgs(message, this, logLevel));
        }

        public void Dispose() { }
        public void Initialize()
        {
            GuiLogMessage("Initializing CMAC component...", NotificationLevel.Info);
        }
        public void PostExecution() { }
        public void PreExecution() { }
        public void Stop() { }
    }
}