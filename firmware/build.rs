//! Hands ESP-IDF's build results (linker arguments, the cfgs of the sdkconfig)
//! from esp-idf-sys to the firmware's build.
fn main() {
    embuild::espidf::sysenv::output();
}
