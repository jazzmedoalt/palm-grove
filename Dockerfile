# Palm Grove site + /admin editor (PHP 8.3 + Apache), for local testing.
FROM php:8.3-apache

# gd (resize/convert photos) and exif (photo rotation) are what admin/index.php uses.
RUN apt-get update \
 && apt-get install -y --no-install-recommends libpng-dev libjpeg-dev libwebp-dev \
 && docker-php-ext-configure gd --with-jpeg --with-webp \
 && docker-php-ext-install gd exif \
 && rm -rf /var/lib/apt/lists/* \
 && printf 'upload_max_filesize=10M\npost_max_size=12M\n' > /usr/local/etc/php/conf.d/uploads.ini

# Apache must own the files: the editor writes pages, photos and admin/.data.
COPY --chown=www-data:www-data . /var/www/html/
