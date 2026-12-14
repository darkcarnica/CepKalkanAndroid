pluginManagement { repositories { google(); mavenCentral(); gradlePluginPortal() } }
dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories { google(); mavenCentral() }
}
rootProject.name = "CepKalkan"
include(":app")

include(":yarax_android")
project(":yarax_android").projectDir = file("../third_party/yarax_android")
