DO $android_constraints$
BEGIN
  LOCK TABLE device_bindings, device_platforms IN SHARE ROW EXCLUSIVE MODE;
  IF EXISTS (
    SELECT 1 FROM pg_constraint
    WHERE conrelid = 'device_bindings'::regclass
      AND conname = 'device_bindings_access_mode_check'
      AND pg_get_constraintdef(oid) NOT LIKE '%android_accessibility_v1%'
  ) THEN
    ALTER TABLE device_bindings DROP CONSTRAINT device_bindings_access_mode_check;
    ALTER TABLE device_bindings ADD CONSTRAINT device_bindings_access_mode_check
      CHECK(access_mode IN ('full_current_account_v1','full_linux_root_v1','android_accessibility_v1'));
  END IF;
  IF EXISTS (
    SELECT 1 FROM pg_constraint
    WHERE conrelid = 'device_platforms'::regclass
      AND conname = 'device_platforms_platform_check'
      AND pg_get_constraintdef(oid) NOT LIKE '%android%'
  ) THEN
    ALTER TABLE device_platforms DROP CONSTRAINT device_platforms_platform_check;
    ALTER TABLE device_platforms ADD CONSTRAINT device_platforms_platform_check
      CHECK(platform IN ('linux','windows','android'));
  END IF;
END
$android_constraints$;
