package tr.edu.aybu.guide

import android.app.Application

class GuideApplication : Application() {
    val state: AppState by lazy { AppState(this) }
}
