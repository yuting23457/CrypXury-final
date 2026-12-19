using System;
using System.Numerics;
using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using System.ComponentModel;
using System.Windows.Controls;
using System.Text;

namespace CrypTool.Plugins.ElGamalConverter
{
    [Author("Anonymous", "coredevs@cryptool.org", "CrypTool 2 Team", "https://www.cryptool.org")]
    [PluginInfo("ElGamal.Properties.Resources", "ConverterCaption", "ConverterTooltip", "ElGamal/userdoc.xml", new[] { "ElGamal/images/converter.png" })]
    [ComponentCategory(ComponentCategory.CiphersModernAsymmetric)]
    public class Converter : ICrypComponent
    {
        [PropertyInfo(Direction.InputData, "Original Message", "Message to convert to a number")]
        public string OriginalMessage { get; set; }

        [PropertyInfo(Direction.OutputData, "Converted Number", "Number obtained from the message")]
        public BigInteger ConvertedNumber { get; set; }


        [PropertyInfo(Direction.InputData, "Converted Number", "Number to convert back to original message")]
        public BigInteger NumberToConvert { get; set; }

        [PropertyInfo(Direction.OutputData, "Restored Message", "Restored original message from the number")]
        public string RestoredMessage { get; set; }


        private ConverterSettings _settings;

        public ISettings Settings
        {
            get => _settings;
            set => _settings = (ConverterSettings)value;
        }

        public void Execute()
        {
            OnGuiLogNotificationOccured?.Invoke(this, new GuiLogEventArgs("Starting ElGamal conversion...", this, NotificationLevel.Info));

            try
            {
                if (!string.IsNullOrEmpty(OriginalMessage))
                {
                    ConvertedNumber = ConvertMessageToNumber(OriginalMessage);
                    OnGuiLogNotificationOccured?.Invoke(this, new GuiLogEventArgs($"Converted number: {ConvertedNumber}", this, NotificationLevel.Info));
                    OnPropertyChanged(nameof(ConvertedNumber));
                }
                else if (NumberToConvert != 0)
                {
                    RestoredMessage = ConvertNumberToMessage(NumberToConvert);
                    OnGuiLogNotificationOccured?.Invoke(this, new GuiLogEventArgs($"Restored message: {RestoredMessage}", this, NotificationLevel.Info));
                    OnPropertyChanged(nameof(RestoredMessage));
                }
                else
                {
                    OnGuiLogNotificationOccured?.Invoke(this, new GuiLogEventArgs("No valid input provided.", this, NotificationLevel.Error));
                }
            }
            catch (Exception ex)
            {
                OnGuiLogNotificationOccured?.Invoke(this, new GuiLogEventArgs($"Error during conversion: {ex.Message}", this, NotificationLevel.Error));
            }
        }

        private string ConvertNumberToMessage(BigInteger number)
        {
            // Convert the BigInteger back to bytes and then to a string
            byte[] messageBytes = number.ToByteArray();
            return Encoding.UTF8.GetString(messageBytes);
        }

        private BigInteger ConvertMessageToNumber(string message)
        {
            // Convert the message to bytes and then to a BigInteger
            byte[] messageBytes = Encoding.UTF8.GetBytes(message);
            BigInteger number = new BigInteger(messageBytes);

            return number;
        }

        public void Initialize()
        {
            _settings = new ConverterSettings();
        }

        public void Dispose() { }

        public void Stop() { }

        public void PreExecution() { }

        public void PostExecution() { }

        public void Pause() { }

        public void Resume() { }

        public UserControl Presentation => null;

        public event GuiLogNotificationEventHandler OnGuiLogNotificationOccured;
        public event StatusChangedEventHandler OnPluginStatusChanged;
        public event PluginProgressChangedEventHandler OnPluginProgressChanged;

        public event PropertyChangedEventHandler PropertyChanged;

        protected void OnPropertyChanged(string name)
        {
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
        }
    }
}
