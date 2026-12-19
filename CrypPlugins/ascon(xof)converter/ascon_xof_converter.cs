using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using System;
using System.ComponentModel;
using System.Globalization;
using System.Text;
using System.Windows.Controls;

namespace CrypTool.Plugins.ascon_xof_converter
{
    // HOWTO: Plugin developer HowTo can be found here: https://github.com/CrypToolProject/CrypTool-2/wiki/Developer-HowTo

    // HOWTO: Change author name, email address, organization and URL.
    [Author("Anonymous", "coredevs@cryptool.org", "CrypTool 2 Team", "https://www.cryptool.org")]
    // HOWTO: Change plugin caption (title to appear in CT2) and tooltip.
    // You can (and should) provide a user documentation as XML file and an own icon.
    [PluginInfo("ASCON(XOF) converter", "Subtract one number from another", "ascon_xof_converter/userdoc.xml", new[] { "ascon(xof)converter/images/xofcon.png" })]
    // HOWTO: Change category to one that fits to your plugin. Multiple categories are allowed.
    [ComponentCategory(ComponentCategory.ToolsMisc)]
    public class ascon_xof_converter : ICrypComponent
    {
        #region Private Variables
        private readonly ascon_xof_converterSettings _settings = new ascon_xof_converterSettings();
        #endregion

        #region Data Properties

        [PropertyInfo(Direction.InputData, "Input Data", "Input can be text, hex string, or byte array")]
        public object InputData { get; set; }

        [PropertyInfo(Direction.OutputData, "Converted Output", "Converted output as text, hex, or byte array")]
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
                    case ascon_xof_converterSettings.ConversionMode.HexToBytes:
                        if (InputData is string hex)
                        {
                            OutputData = HexStringToByteArray(hex);
                            GuiLogMessage($"Converted hex string ({hex.Length / 2} bytes) → byte array.", NotificationLevel.Info);
                        }
                        else
                        {
                            GuiLogMessage("Expected string input for Hex → Bytes.", NotificationLevel.Error);
                            return;
                        }
                        break;

                    case ascon_xof_converterSettings.ConversionMode.BytesToHex:
                        if (InputData is byte[] bytes1)
                        {
                            OutputData = ByteArrayToHexString(bytes1);
                            GuiLogMessage($"Converted byte array ({bytes1.Length} bytes) → hex string.", NotificationLevel.Info);
                        }
                        else
                        {
                            GuiLogMessage("Expected byte[] input for Bytes → Hex.", NotificationLevel.Error);
                            return;
                        }
                        break;

                    case ascon_xof_converterSettings.ConversionMode.TextToBytes:
                        if (InputData is string text)
                        {
                            OutputData = Encoding.UTF8.GetBytes(text);
                            GuiLogMessage($"Converted UTF-8 text ({text.Length} chars) → byte array.", NotificationLevel.Info);
                        }
                        else
                        {
                            GuiLogMessage("Expected string input for Text → Bytes.", NotificationLevel.Error);
                            return;
                        }
                        break;

                    case ascon_xof_converterSettings.ConversionMode.BytesToText:
                        if (InputData is byte[] bytes2)
                        {
                            OutputData = Encoding.UTF8.GetString(bytes2);
                            GuiLogMessage($"Converted byte array ({bytes2.Length} bytes) → UTF-8 text.", NotificationLevel.Info);
                        }
                        else
                        {
                            GuiLogMessage("Expected byte[] input for Bytes → Text.", NotificationLevel.Error);
                            return;
                        }
                        break;

                    case ascon_xof_converterSettings.ConversionMode.AutoDetect:
                        OutputData = AutoDetectConvert(InputData);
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
                throw new ArgumentException("Hex string must have even length.");

            byte[] bytes = new byte[hex.Length / 2];
            for (int i = 0; i < bytes.Length; i++)
                bytes[i] = byte.Parse(hex.Substring(i * 2, 2), NumberStyles.HexNumber);
            return bytes;
        }

        private static string ByteArrayToHexString(byte[] bytes)
        {
            return BitConverter.ToString(bytes).Replace("-", "");
        }

        private static object AutoDetectConvert(object input)
        {
            if (input is string s)
            {
                // Auto detect if string looks like hex (only hex chars and even length)
                string cleaned = s.Replace(" ", "").Replace("-", "");
                bool isHex = cleaned.Length % 2 == 0 && System.Text.RegularExpressions.Regex.IsMatch(cleaned, @"\A\b[0-9a-fA-F]+\b\Z");
                if (isHex)
                    return HexStringToByteArray(cleaned);
                else
                    return Encoding.UTF8.GetBytes(s);
            }
            else if (input is byte[] b)
            {
                return ByteArrayToHexString(b);
            }
            else
            {
                throw new ArgumentException("Unsupported input type. Use string or byte[].");
            }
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
