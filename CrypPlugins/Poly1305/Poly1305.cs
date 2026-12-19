using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using System;
using System.ComponentModel;
using System.Windows.Controls;
using Org.BouncyCastle.Crypto.Macs;
using Org.BouncyCastle.Crypto.Parameters;

namespace CrypTool.Plugins.Poly1305
{
    [Author("Anonymous", "coredevs@cryptool.org", "CrypTool 2 Team", "https://www.cryptool.org")]
    [PluginInfo("Poly1305", "A MAC Algorithm", "Poly1305/userdoc.xml", new[] { "Poly1305/poly1305.png" })]
    [ComponentCategory(ComponentCategory.HashFunctions)]
    public class Poly1305 : ICrypComponent
    {
        #region Data Properties

        [PropertyInfo(Direction.InputData, "Message", "The message to calculate the Poly1305 MAC.")]
        public byte[] Message { get; set; }

        [PropertyInfo(Direction.InputData, "Key", "The 256-bit one-time key for Poly1305.")]
        public byte[] Key { get; set; }

        [PropertyInfo(Direction.OutputData, "Poly1305 Value", "The calculated Poly1305 MAC value.")]
        public byte[] Poly1305Value { get; set; }

        #endregion

        #region Settings

        private readonly Poly1305Settings _settings = new Poly1305Settings();
        public ISettings Settings => _settings;
        public UserControl Presentation => null;

        #endregion

        #region IPlugin Members

        public void PreExecution() { }

        public void Execute()
        {
            GuiLogMessage("Starting Poly1305 calculation...", NotificationLevel.Info);

            try
            {
                // 輸入驗證
                if (!ValidateInputs())
                {
                    return;
                }

                // 執行計算
                CalculatePoly1305();

                // 紀錄輸出
                GuiLogMessage($"Poly1305 calculation completed successfully: {BitConverter.ToString(Poly1305Value).Replace("-", "")}", NotificationLevel.Info);
            }
            catch (Exception ex)
            {
                GuiLogMessage($"Error during Poly1305 calculation: {ex.Message}", NotificationLevel.Error);
            }
        }

        public void PostExecution() { }
        public void Stop() { }
        public void Initialize()
        {
            GuiLogMessage("Initializing Poly1305 component...", NotificationLevel.Info);
        }
        public void Dispose() { }

        #endregion

        #region Helper Methods

        /// <summary>
        /// Validates the inputs before calculation.
        /// </summary>
        /// <returns>True if inputs are valid, false otherwise.</returns>
        private bool ValidateInputs()
        {
            if (Message == null || Message.Length == 0)
            {
                GuiLogMessage("Error: The input message is null or empty.", NotificationLevel.Error);
                return false;
            }

            if (Key == null || Key.Length != 32) // Poly1305 requires a 256-bit key
            {
                GuiLogMessage("Error: The key is null or not 32 bytes long (Poly1305 requires 256 bits).", NotificationLevel.Error);
                return false;
            }

            GuiLogMessage("Input validation passed.", NotificationLevel.Info);
            return true;
        }

        /// <summary>
        /// Performs the Poly1305 MAC calculation.
        /// </summary>
        private void CalculatePoly1305()
        {
            var mac = new Org.BouncyCastle.Crypto.Macs.Poly1305();
            var keyParam = new KeyParameter(Key);
            mac.Init(keyParam);

            mac.BlockUpdate(Message, 0, Message.Length);

            byte[] result = new byte[16]; // Poly1305 MAC is always 16 bytes
            mac.DoFinal(result, 0);

            Poly1305Value = result;
            OnPropertyChanged(nameof(Poly1305Value));
        }

        /// <summary>
        /// Logs a message and raises property change event.
        /// </summary>
        /// <param name="message">The message to log.</param>
        /// <param name="logLevel">The severity level of the log.</param>
        private void GuiLogMessage(string message, NotificationLevel logLevel)
        {
            EventsHelper.GuiLogMessage(OnGuiLogNotificationOccured, this, new GuiLogEventArgs(message, this, logLevel));
        }

        /// <summary>
        /// Raises property changed event for data bindings.
        /// </summary>
        /// <param name="name">The name of the property that changed.</param>
        private void OnPropertyChanged(string name)
        {
            EventsHelper.PropertyChanged(PropertyChanged, this, new PropertyChangedEventArgs(name));
        }

        #endregion

        #region Events

        public event PropertyChangedEventHandler PropertyChanged;
        public event StatusChangedEventHandler OnPluginStatusChanged;
        public event GuiLogNotificationEventHandler OnGuiLogNotificationOccured;
        public event PluginProgressChangedEventHandler OnPluginProgressChanged;

        #endregion
    }
}
