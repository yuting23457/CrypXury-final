using System.ComponentModel;
using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;

namespace CrypTool.Plugins.LightweightCryptography
{
    public class LightweightCryptographySettings : ISettings
    {
        #region Private Variables

        private int someParameter = 0;

        #endregion

        #region TaskPane Settings

        [TaskPane("SomeParameter", "parameter", null, 1, false, ControlType.NumericUpDown, ValidationType.RangeInteger, 0, int.MaxValue)]
        public int SomeParameter
        {
            get { return someParameter; }
            set
            {
                if (someParameter != value)
                {
                    someParameter = value;
                    OnPropertyChanged("SomeParameter");
                }
            }
        }

        #endregion

        #region Events

        public event PropertyChangedEventHandler PropertyChanged;

        private void OnPropertyChanged(string propertyName)
        {
            EventsHelper.PropertyChanged(PropertyChanged, this, propertyName);
        }

        #endregion

        public void Initialize() { }
    }
}
