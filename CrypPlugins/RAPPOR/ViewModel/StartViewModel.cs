using System;

namespace CrypTool.Plugins.RAPPOR.ViewModel
{
    /// <summary>
    /// Internal class of the state view model, handling the ui logic of the start view.
    /// </summary>
    public class StartViewModel : IViewModelBase
    {
        /// <summary>
        /// Name of the start view model.
        /// </summary>
        private readonly string name;
        /// <summary>
        /// Constructor for the start view model.
        /// </summary>
        public StartViewModel()
        {
            name = "{Loc Start}";
        }
        /// <summary>
        /// Empty constructer class for drawing on the canvas. The canvas is handled by the start
        /// xaml.
        /// </summary>
        public void DrawCanvas()
        {
        }

        /// <summary>
        /// Getter for the name of the start view model.
        /// </summary>
        /// <returns>Returns the name of the start view model as an string.</returns>
        public string GetName()
        {
            return name;
        }
#pragma warning disable CS0109 // 成員未隱藏所繼承的成員; 不需要 new 關鍵字
        public new void ChangeButton(Boolean ru)
#pragma warning restore CS0109 // 成員未隱藏所繼承的成員; 不需要 new 關鍵字
        {
        }
        public void CreateHeatMapViewText(int a)
        {
        }
    }
}