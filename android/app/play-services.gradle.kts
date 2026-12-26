// Google's push for every build but F-Droid's (applied from build.gradle.kts).
apply(plugin = "com.google.gms.google-services")

dependencies {
    "implementation"(platform("com.google.firebase:firebase-bom:33.7.0"))
    "implementation"("com.google.firebase:firebase-messaging")
}
