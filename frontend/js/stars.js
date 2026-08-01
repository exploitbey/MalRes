class StarryNight {
    constructor() {
        this.canvas = document.createElement('canvas');
        this.ctx = this.canvas.getContext('2d');
        this.canvas.style.position = 'fixed';
        this.canvas.style.top = '0';
        this.canvas.style.left = '0';
        this.canvas.style.width = '100vw';
        this.canvas.style.height = '100vh';
        this.canvas.style.pointerEvents = 'none';
        this.canvas.style.zIndex = '-2'; // Behind the red aura
        document.body.appendChild(this.canvas);

        this.stars = [];
        this.numStars = window.innerWidth < 768 ? 100 : 300;

        window.addEventListener('resize', () => this.resize());
        this.init();
        this.animate();
    }

    init() {
        this.resize();
        this.stars = [];
        for (let i = 0; i < this.numStars; i++) {
            this.stars.push({
                x: Math.random() * this.canvas.width,
                y: Math.random() * this.canvas.height,
                radius: Math.random() * 1.5,
                alpha: Math.random(),
                speed: (Math.random() * 0.02) + 0.005,
                twinkleDirection: Math.random() > 0.5 ? 1 : -1
            });
        }
    }

    resize() {
        this.canvas.width = window.innerWidth;
        this.canvas.height = window.innerHeight;
    }

    animate() {
        this.ctx.clearRect(0, 0, this.canvas.width, this.canvas.height);

        for (let star of this.stars) {
            // Twinkle logic
            star.alpha += star.speed * star.twinkleDirection;
            if (star.alpha <= 0.1) {
                star.alpha = 0.1;
                star.twinkleDirection = 1;
            } else if (star.alpha >= 1) {
                star.alpha = 1;
                star.twinkleDirection = -1;
            }

            this.ctx.beginPath();
            this.ctx.arc(star.x, star.y, star.radius, 0, Math.PI * 2);
            // Some stars have a slight red tint, most are white
            const isRed = Math.random() > 0.95;
            this.ctx.fillStyle = isRed ? `rgba(255, 50, 50, ${star.alpha})` : `rgba(255, 255, 255, ${star.alpha})`;
            
            if (star.alpha > 0.8) {
                this.ctx.shadowBlur = isRed ? 10 : 5;
                this.ctx.shadowColor = isRed ? '#ff0000' : '#ffffff';
            } else {
                this.ctx.shadowBlur = 0;
            }
            
            this.ctx.fill();
        }

        requestAnimationFrame(() => this.animate());
    }
}

document.addEventListener('DOMContentLoaded', () => {
    new StarryNight();
});
