using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using System;
using System.ComponentModel;
using System.Globalization;
using System.Text;
using System.Windows.Controls;
using static CrypTool.Plugins.ascon_converter.ascon_converterSettings;

namespace CrypTool.Plugins.ascon_converter
{
    // HOWTO: Plugin developer HowTo can be found here: https://github.com/CrypToolProject/CrypTool-2/wiki/Developer-HowTo

    // HOWTO: Change author name, email address, organization and URL.
    [Author("Anonymous", "coredevs@cryptool.org", "CrypTool 2 Team", "https://www.cryptool.org")]
    // HOWTO: Change plugin caption (title to appear in CT2) and tooltip.
    // You can (and should) provide a user documentation as XML file and an own icon.
    [PluginInfo("ASCON(AEAD)converter", "Subtract one number from another", "ascon_converter/userdoc.xml", new[] { "ascon converter/images/converter.png" })]
    // HOWTO: Change category to one that fits to your plugin. Multiple categories are allowed.
    [ComponentCategory(ComponentCategory.ToolsMisc)]
    public class ascon_converter : ICrypComponent
    {
        #region Private Variables
        private readonly ascon_converterSettings _settings = new ascon_converterSettings();
        #endregion

        #region Data Properties

        [PropertyInfo(Direction.InputData, "Input Data", "Input hex string, text, or byte array")]
        public object InputData { get; set; }

        [PropertyInfo(Direction.OutputData, "Converted Output", "Converted data (byte array, hex string, or text)")]
        public object OutputData { get; set; }

        #endregion

        #region IPlugin Members

        public ISettings Settings => _settings;
        public UserControl Presentation => null;

        public void Initialize() { }
        public void Dispose() { }
        public void PreExecution() { }
        public void PostExecution() { }
        public void Stop() { }

        public void Execute()
        {
            try
            {
                ProgressChanged(0, 1);

                if (InputData == null)
                {
                    GuiLogMessage("No input data provided.", NotificationLevel.Warning);
                    return;
                }

                switch (_settings.Mode)
                {
                    case ConversionMode.HexToBytes:
                        if (InputData is string hex)
                        {
                            byte[] bytes = HexStringToByteArray(hex);
                            OutputData = bytes;
                            GuiLogMessage($"Converted hex string to byte array ({bytes.Length} bytes).", NotificationLevel.Info);
                        }
                        else
                        {
                            GuiLogMessage("Expected string input for Hex → Bytes.", NotificationLevel.Error);
                        }
                        break;

                    case ConversionMode.BytesToHex:
                        if (InputData is byte[] bytes1)
                        {
                            string Hex = ByteArrayToHexString(bytes1);
                            OutputData = Hex;
                            GuiLogMessage($"Converted byte array ({bytes1.Length} bytes) to hex string.", NotificationLevel.Info);
                        }
                        else
                        {
                            GuiLogMessage("Expected byte[] input for Bytes → Hex.", NotificationLevel.Error);
                        }
                        break;

                    case ConversionMode.TextToBytes:
                        if (InputData is string text)
                        {
                            byte[] bytes = Encoding.UTF8.GetBytes(text);
                            OutputData = bytes;
                            GuiLogMessage($"Converted text to byte array ({bytes.Length} bytes).", NotificationLevel.Info);
                        }
                        else
                        {
                            GuiLogMessage("Expected string input for Text → Bytes.", NotificationLevel.Error);
                        }
                        break;

                    case ConversionMode.BytesToText:
                        if (InputData is byte[] bytes2)
                        {
                            string Text = Encoding.UTF8.GetString(bytes2);
                            OutputData = Text;
                            GuiLogMessage($"Converted byte array ({bytes2.Length} bytes) to text.", NotificationLevel.Info);
                        }
                        else
                        {
                            GuiLogMessage("Expected byte[] input for Bytes → Text.", NotificationLevel.Error);
                        }
                        break;
                }

                OnPropertyChanged(nameof(OutputData));
                ProgressChanged(1, 1);
            }
            catch (Exception ex)
            {
                GuiLogMessage($"Error during conversion: {ex.Message}", NotificationLevel.Error);
            }
        }

        #endregion

        #region Conversion Helpers

        private static byte[] HexStringToByteArray(string hex)
        {
            hex = hex.Replace(" ", "").Replace("-", "");
            if (hex.Length % 2 != 0)
                throw new ArgumentException("Hex string must have an even length.");

            byte[] bytes = new byte[hex.Length / 2];
            for (int i = 0; i < bytes.Length; i++)
                bytes[i] = byte.Parse(hex.Substring(i * 2, 2), NumberStyles.HexNumber);
            return bytes;
        }

        private static string ByteArrayToHexString(byte[] bytes)
        {
            return BitConverter.ToString(bytes).Replace("-", "");
        }

        #endregion

        #region Event Handling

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
    }
}
