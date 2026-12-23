#!/bin/bash
# Кладёт расширение в /Library/Kulpu, где изменить или удалить его можно только с паролем администратора Mac.
# Запуск и обновление: sudo bash protect-mac.sh
set -eu

TARGET=/Library/Kulpu
SOURCE="$(cd "$(dirname "$0")" && pwd)/kulpu"

if [ "$(id -u)" -ne 0 ]; then
  echo "Нужны права администратора. Запустите так: sudo bash \"$0\""
  exit 1
fi

if [ ! -f "$SOURCE/manifest.json" ]; then
  echo "Рядом со скриптом нет папки kulpu. Распакуйте архив целиком и запустите скрипт из него."
  exit 1
fi

# Сначала готовим копию рядом и только потом меняем старую: сбой копирования не оставит вас без расширения.
NEW="$(mktemp -d "$TARGET.new.XXXXXX")"
cp -R "$SOURCE/." "$NEW/"
chown -R 0:0 "$NEW"
chmod -R u=rwX,go=rX "$NEW"

# Скрипт ничего не удаляет: прежняя версия остаётся рядом под другим именем.
if [ -e "$TARGET" ]; then
  OLD="$TARGET.old.$(date +%Y%m%d-%H%M%S)"
  mv "$TARGET" "$OLD"
  echo "Прежняя версия сохранена в $OLD, её можно удалить."
fi
mv "$NEW" "$TARGET"

echo "Готово: расширение лежит в $TARGET и защищено паролем администратора."
echo "Теперь в chrome://extensions нажмите «Загрузить распакованное расширение» и выберите эту папку."
echo "Если расширение уже загружено из $TARGET, нажмите круглую стрелку на карточке Kulpu."
